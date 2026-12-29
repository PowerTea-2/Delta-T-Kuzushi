# Delta-T

**Delta-T** is a serverless, peer-to-peer encrypted file transfer tool, forked from ClockWork.
Two machines talk directly to each other. There is no relay, no account and no rendezvous server.
On the wire, every packet looks like the same random noise.

It comes as a **desktop app** for Linux and Windows and as a **terminal program**. Both share the same contacts, settings and log, and they talk to each other.

![Delta-T desktop app](docs/screenshot.png)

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
  - End-to-end BLAKE2b-256 hash of every file. A file whose hash does not match is deleted.
  - An interrupted transfer resumes from where it stopped: run the same transfer again.
  - Until it is complete, a file is called `<name>.<random>.dtpart`. What can be resumed is recorded in
    `~/.config/mpcp/resume/` (private), never beside the file, so nothing a peer sends can pose as a partial download.
    Transfers interrupted by an older version start over; its leftover `.dtpart` files can be deleted.
  - Files that arrive never replace files that are there: they get another name (`name (2).ext`), and once 999 of
    those are taken the transfer is refused. The exception is `--out FILE`, naming one file yourself: that file is overwritten.
- **Tripwire.** A sustained shift in round-trip time (possible interception) wipes the session keys and aborts. A canary log is written.
- **Replay and injection.** Every packet carries an authenticated counter: a recorded packet played back is dropped, and so is a recorded handshake. Forged packets are dropped too. They cannot stop a transfer; when many arrive, you are warned and the log records it (`TAMPER`).
- **Hardening:** see [Security notes](#security-notes). In short:
  - On Linux each transfer runs confined (Landlock): it can change only the folder it saves into, read only what it sends, and start no program.
  - Names from the other side are cleaned: no path tricks, no terminal escapes, no hidden or right-to-left characters that disguise a file type.
  - A peer cannot fill your disk or send more than it announced.
  - Hardened build (PIE, full RELRO, stack protector, fortified calls); the parsers of everything the network sends are fuzzed in CI.
  - Secrets are kept in locked memory, codes are typed hidden, no core dumps, no ptrace by other processes (Linux), and all files Delta-T creates are private to you.
- **Easy to drive:**
  - A desktop app: pick a contact, drop a file, press Send. People, Server, Inbox, Activity and Settings each have a tab.
  - A console in the terminal: modules in folders, with Tab completion, history and built-in help.
  - Every module is also one command line for scripts, with JSON output and an exit status that says what went wrong.
  - Errors name what failed, on what, the system's reason and its number, the error code and the line of source that reported it.
  - Files and folders are picked in your desktop's own file chooser window, or in a built-in terminal browser when there is no desktop (SSH, server).
  - Settings are changed in the app or with `config/set`, and saved.
  - Received files go to your Downloads folder by default.
- **Profiles:**
  - `default`: LAN or internet.
  - `fast`: fewer decoys, no size padding.
  - `stealth`: paired contacts only, rate-limited jittered pacing, more decoys.
  - `lan`: no STUN/UPnP traffic at all.

---

## Install

### Linux

```sh
git clone https://github.com/PowerTea-2/Delta-T-Kuzushi.git
cd Delta-T-Kuzushi
./install.sh
```

`install.sh` installs the build dependencies with your distribution's package manager (apt, dnf, pacman, zypper, apk, xbps or emerge; it asks for your password through `sudo`). It then builds Delta-T and installs it for your user into `~/.local`. **Delta-T** then appears in your app launcher with its icon.

| option | |
|---|---|
| `--system` | install into `/usr/local` for every user |
| `--cli` | terminal program only (no GTK needed) |
| `--no-deps` | skip the package manager step |
| `--prefix DIR` | install somewhere else |
| `--uninstall` | remove it again (give the same `--system`/`--prefix`) |

### Windows 10 / 11

1. Download the source ([zip](https://github.com/PowerTea-2/Delta-T-Kuzushi/archive/refs/heads/main.zip)) and unpack it.
2. Double-click **`install.bat`**.

The script installs everything it needs:
- [MSYS2](https://www.msys2.org), the build environment, through `winget` or else straight from MSYS2's GitHub releases. This step is skipped when MSYS2 is already installed.
- MSYS2's compiler, libsodium, zstd and GTK 3.

It then builds Delta-T and installs a self-contained copy into `%LOCALAPPDATA%\Programs\Delta-T`. That copy does not need MSYS2 at run time. The install also adds:
- **Delta-T** to the Start menu and the desktop;
- `delta-t` (the terminal program) to your PATH;
- an entry under *Settings → Apps*, for uninstalling.

No administrator rights are needed.

| option | |
|---|---|
| `install.bat -Firewall` | also allow Delta-T through Windows Firewall now (asks for admin rights) |
| `install.bat -NoDesktopShortcut` | Start menu entry only |
| `install.bat -NoPath` | do not put `delta-t` on PATH |
| `install.bat -Uninstall` | remove Delta-T (or use *Settings → Apps*) |

Without `-Firewall`, Windows asks the first time Delta-T receives a file: choose **Allow**.

A ready-built Windows folder is attached to each [release](https://github.com/PowerTea-2/Delta-T-Kuzushi/releases), and to every CI run as the `Delta-T-windows-x64` artifact. Unzip it anywhere and run `bin\delta-t-gui.exe`.

### Building by hand

You need a C compiler, GNU `make`, `pkg-config`, libsodium and zstd. The desktop app also needs GTK 3. If `make` on your system is another make (BSD, BusyBox, POSIX), run `gmake` instead.

```sh
make            # delta-t + delta-t-gui
make cli        # terminal program only
make test       # loopback self-test
make fuzz       # fuzz the network parsers (clang with libFuzzer), FUZZ_TIME=60 s each
make install    # PREFIX=~/.local by default
```

| system | packages |
|---|---|
| Debian / Ubuntu | `build-essential pkg-config libsodium-dev libzstd-dev libgtk-3-dev` |
| Fedora | `gcc make pkgconf-pkg-config libsodium-devel libzstd-devel gtk3-devel` |
| Arch | `base-devel libsodium zstd gtk3` |
| Windows (MSYS2 UCRT64) | `make mingw-w64-ucrt-x86_64-{gcc,pkgconf,libsodium,zstd,gtk3}` |

On Windows, run `make` in the *MSYS2 UCRT64* shell. `packaging/windows/bundle.sh DIR` then gathers the programs and their DLLs into a folder that runs without MSYS2.

---

## Desktop app

Start **Delta-T** from your app launcher or the Start menu. It opens with a short animation; a click or a key skips it, and it is left out when your desktop turns animations off.

- **People.** Your contacts are on the left, with *Someone with a code* for everyone else. A steel seal marks a paired contact; a contact with only an address has an outline. Pick one to send to them, wait for them, and see what passed between you.
- **Send.** Drop a file or folder on the page, or choose one, then press **Send**. For *Someone with a code*, type their address and a one-time code: press **New** and pass the code on.
- **Receive.** Press **Wait for &lt;name&gt;**, or **Wait for any contact** above the list. For *Someone with a code*, both sides type the same code. The addresses to give the sender appear at the bottom of the window.
- **Collect from a server.** For a paired contact with an address, **Collect** fetches what their server queued for you, oldest first: everything, or with the switch off only the oldest item. The bottom bar says when nothing is queued, or when the server does not answer.
- **Contacts.** **Pair a device** walks both sides through pairing: one shows a code, the other types it, and both compare the safety code. **Add address** stores an address you send to with codes. **Edit** and **Remove** are next to the contact's name.
- **Server.** **Start server** at the top of the tab. Under *Outbox*, pick a contact and use **Add files**, **Add folder**, or drop files on it: copies are queued for that contact, even while the server runs. The list shows what goes next. **Remove** takes an item out of the queue (it goes to the Trash). *Turned away* lists the connections the server refused. Everything you received appears under *Inbox*.
- **Inbox, Activity, Settings.** These match the folders of the terminal program, described below. *Activity* shows the transaction log, including what you queued and removed, and can verify its chain.

The bar at the bottom shows progress, speed and time left, with **Stop**. Its row of cells stands for the wire: one cell sweeps while Delta-T waits for the other side, the cells flicker while data flows, and they turn red after a failure. A stopped transfer resumes when you run it again. **Details** shows the full technical output.

---

## Terminal program

Run `delta-t` for the console:

```
        /\
       /  \
      / /\ \      ######b.  #######  ##       ########   .###.        ########
     / /  \ \     ##   `##b ##       ##          ##     ##' `##          ##
    / / /\ \ \    ##    ##  #####    ##          ##    ##     ##  ###    ##
   / / /__\ \ \   ##    ##  ##       ##          ##    #########         ##
  / /________\ \  ##   ,##P ##       ##          ##    ##     ##         ##
 /______________\ ######P'  #######  #######     ##    ##     ##         ##

       =[ delta-t v5.0 - direct, encrypted, nobody in between    ]
+ -- --=[ 25 modules in 6 folders                                ]

delta-t > use transfer/send
delta-t transfer(send) > set TO alice
TO => alice
delta-t transfer(send) > set PATH ~/photos
PATH => ~/photos
delta-t transfer(send) > run
[*] delta-t transfer/send ~/photos --to=alice
```

Everything Delta-T does is a **module** in one of six folders:

| folder | modules |
|---|---|
| `transfer/` | `send`, `recv`, `code` (make a one-time code) |
| `contact/` | `list`, `invite`, `join` (the two sides of pairing), `add`, `address`, `remove` |
| `server/` | `start`, `inbox`, `release`, `delete`, `offer` (put a copy in an outbox), `outbox` |
| `log/` | `show`, `verify` |
| `config/` | `show`, `set`, `unset` |
| `system/` | `id`, `version`, `errors`, `test`, `bench` |

| in the console | |
|---|---|
| `ls [FOLDER]`, `cd FOLDER`, `search WORD` | look around |
| `use MODULE`, `back` | take a module, leave it; `use 3` takes number 3 of the last list |
| `options`, `info` | what can be set, and what it means |
| `set OPTION [VALUE]`, `unset OPTION` | without a value you pick it: a file, a contact, an item |
| `run` | do it; the line it prints is the same thing as a command line |
| `help`, `banner`, `exit` | |

A whole command line works in the console too: `send ~/photos --to alice`. Tab completes commands, modules, options, contacts and paths; the arrow keys bring back earlier lines (on Windows, only the latter); Ctrl-C stops what is running, not the console.

### Picking files

`send` without a path, and `set PATH` without a value, let you pick the file or folder. You can also type, paste or drag-and-drop a path.

- **On a desktop** (X11 or Wayland), the system's own file chooser window opens: `zenity` (GNOME and most desktops), `kdialog` (KDE), `yad` or `qarma`, whichever is installed.
- **Without a desktop**, or if none of those is installed, a built-in browser lists the folder in the terminal:
  - folders first, with sizes;
  - type a number to open a folder or choose a file;
  - `0` goes up, `~` goes home, `h` shows hidden files, `.` chooses the current folder, `q` cancels;
  - long folders are split into pages (`Enter`/`n`, `p`).

No shell is involved: Delta-T starts the picker program directly, so it works the same under bash, zsh, fish or anything else. `delta-t config/set file_picker terminal` switches to the terminal browser for good.

### 1. Pair with someone you trust (once)

```sh
delta-t pair --invite
delta-t pair --join 203.0.113.7
```

1. One person runs the first line and gives the code it shows to the other person, face to face or over a secure messenger.
2. The other person runs the second line, with the first person's address, and types the code.
3. Both screens show a **safety code**. Check they match: if they do, nobody sat in between.
4. Each side names the contact and stores its address. A dynamic-DNS hostname works if the IP changes.

If both of you are behind NAT without UPnP, the inviter also gives the joiner's address (`--invite --address ADDR`), so both sides punch through at once.

### 2. Send and receive

```sh
delta-t recv                                   # from any paired contact, into the download folder
delta-t recv --from alice --out ~/incoming
delta-t send ./photos --to alice
delta-t send --to alice                        # pick the file
delta-t send big.iso --to 203.0.113.7          # someone who is not paired: asks for a one-time code
```

**Paired contacts** need nothing else. **Anyone else** uses a one-time code:

- The receiver presses Enter to make one (8 words) and tells it to the sender, face to face or over a secure messenger.
- The sender types it (it is not shown on screen).
- Either side can make the code; the other one types it.
- If both peers are behind NAT without UPnP, the receiver also gives the sender's address (`--from ADDR`).

Received files go to the download folder: `~/Downloads` if it exists, otherwise `~/Delta-T/received`. Change it with `delta-t config/set download_dir DIR`.

Addresses can be written `203.0.113.7`, `203.0.113.7:10000`, `host.example`, `2001:db8::7` or `[2001:db8::7]:10000`. A name with several addresses (IPv6 and IPv4) is tried on all of them at once; the first that answers is used.

### Finding your address

No website needed. When it starts, Delta-T prints every address the other person could use:
- **LAN**: for the same network.
- **INTERNET (IPv6)**: your machine's own global IPv6 address. There is no NAT, so it works even behind carrier-grade NAT (mobile, some ISPs).
- **INTERNET (UPnP)**: your router's public IPv4 address, with the port forwarded automatically. Only your router is asked.
  - The forward lasts two hours. It is renewed while a session or the server runs, removed at the end, and runs out by itself after a crash (the next start on the same network also removes it).
  - A forward that is already there is never replaced or deleted. If it leads here, it is used; if it leads to another device, choose another port.
  - Some routers only offer forwards that never expire. They are not used unless you set `upnp_permanent = true`.
- **INTERNET (STUN)**: your public IPv4 address as seen by a public STUN server (Google, Cloudflare).
  - They see only your IP and port, the same as a "what is my IP" website.
  - They never see your peer or your files.
  - Turn it off with `delta-t config/set stun off`, `--no-stun` or the `stealth` profile. UPnP still works.

Send the right address to the other person yourself (face to face, a secure messenger). Paired contacts store it once.

Delta-T also warns when the router's own internet address is private (carrier-grade NAT or two routers): then nobody on the internet can reach that IPv4 address, and IPv6 or the other side being reachable is the way through.

### Firewalls

- If **firewalld** or **ufw** is active, Delta-T offers to open the UDP port for the length of the transfer and closes it again afterwards, also after Ctrl-C or a kill. It asks for your password through `sudo` (the desktop app uses `pkexec`).
- Only what the session added is removed. A rule of yours for that port is found first and left alone, also a `deny` or `limit` rule (the port then stays as you set it).
- After a crash or power loss, the next session closes what was left open. It knows from a private record in `~/.config/mpcp/firewall-<port>`.
- **Windows:** Windows Firewall asks once, the first time Delta-T receives. Or install with `-Firewall`.
- Without them nothing is asked: a plain iptables/nftables setup usually lets the replies through.
- `--open-firewall` opens the port without asking (firewalld, ufw, else iptables + ip6tables).

### 3. Server mode

`delta-t serve` runs an always-on endpoint for your paired contacts.

- **Who may connect.** The server needs the contact's identity *and* the address you stored for them. The contact needs your address. A packet from any other address is dropped before any key is tried, and the attempt is logged.
  - For IPv6 contacts the check is on their /64 network, because IPv6 hosts rotate the last part of their address (privacy addresses).
- **A contact sends to you.** The file lands in `~/Delta-T/inbox/<alias>/` as `<name>.quarantine`:
  - mode 000: not readable, not executable;
  - folders stay packed;
  - it is never opened or unpacked automatically.
  - it gets that name and lock only after its hash matched. Until then it is `<name>.<random>.dtpart`, mode 0600, and
    the inbox neither lists nor releases it. The inbox lists only locked (mode 000) items.
- **Releasing a file.** `delta-t inbox` lists what arrived; `delta-t release N`, or `release CONTACT/NAME`, unlocks an item:
  - files are moved to `~/Delta-T/released/<alias>/` with mode 0600, never executable;
  - folders are unpacked there with the same safe extraction.
    If it fails or is stopped (Ctrl-C), what was unpacked is removed and the item stays in quarantine.
    An archive may hold up to 500,000 entries, 66 folders deep.
- **A contact fetches from you.** `delta-t offer PATH --to CONTACT` puts a copy in `~/Delta-T/outbox/<alias>/`; so does *Outbox* in the desktop app.
  - When that contact runs `recv --from <server alias>`, it gets the oldest item. In the desktop app, *Receive → Collect from &lt;name&gt;'s server* gets all of them.
  - The item then moves to `outbox/<alias>/sent/`.
  - An empty outbox answers "nothing queued".
- **Names (dynamic DNS).** Contacts' host names are looked up again every two minutes while the server runs. If a lookup fails, the last address that worked stays valid, and the server goes on waiting.
- **Removing a contact** takes effect within a few seconds, also in the middle of a transfer. An added contact or an edited address needs a server restart.
- **One contact at a time.** A contact that sends no real data for two minutes (decoys do not count, and less than about 2.6 KB/s is treated the same) is cut off, and the others go first. A partial file is kept and resumed.
- **Refused packets** are summed up in the log, at most one line in ten minutes. Handshake attempts are limited per address and in total, before anything is decrypted.
- **Reachability.** The server must be reachable:
  - IPv4: a LAN, a port forward or UPnP;
  - IPv6: allow inbound UDP 10000 to the server in the router's IPv6 firewall. No port forward is needed.

### 4. Log

`~/.config/mpcp/transfers.log` gets one line per event: time, event, contact, address, identity, file name, size, BLAKE2b hash, status. Each line also carries a chain value.

```sh
delta-t log --tail 50
delta-t log --verify
```

`--verify` exits with 79 if any line was changed or removed.

### 5. In scripts

Every module is one command line: `delta-t FOLDER/MODULE [ARGUMENTS]`. `delta-t help` lists them, `delta-t help transfer/send` explains one.

```sh
if ! path=$(delta-t recv --from alice --quiet); then
    echo "failed with status $?" >&2
fi
```

- **`--quiet`** prints errors on stderr and nothing on stdout, or only where the file is (`recv`, `release`, `offer`). Modules that exist to print something, such as `log/show`, refuse it.
- **`--json`** prints one JSON object a line on stdout; everything meant for people goes to stderr.
- Neither ever asks a question: what is missing is an error. Without them, `delta-t` asks what it needs, also in a pipe.
- **One-time codes** never go on the command line, where other programs could read them: `--psk-file FILE` takes the first line of a file, `--psk-file -` that of stdin. `delta-t code` makes one.

```
$ delta-t recv --from alice --json 2>/dev/null
{"time":"2026-01-02T03:04:05Z","event":"address","kind":"lan","address":"192.0.2.2:10000","how":"eth0"}
{"time":"2026-01-02T03:04:05Z","event":"ready","port":10000}
{"time":"2026-01-02T03:04:09Z","event":"progress","doing":"recv","done":31457280,"total":60000000,"bytes_per_second":31457280}
{"time":"2026-01-02T03:04:10Z","event":"recv","ok":true,"peer":"alice","address":"198.51.100.4:10000","identity":"9d96 a436 5514 aa42","name":"photo.raw","size":60000000,"blake2b":"8914a43c…","code":"MPCP_OK","note":""}
{"time":"2026-01-02T03:04:10Z","event":"saved","path":"/home/me/Downloads/photo.raw"}
{"time":"2026-01-02T03:04:10Z","event":"end","ok":true,"exit":0}
```

| event | when |
|---|---|
| `address`, `ready` | an address of this device; the port is open |
| `progress` | once a second during a transfer |
| `send`, `recv`, `pair`, `reject`, `tamper`, `release`, `delete` | what also goes into the log |
| `saved`, `nothing` | where the file is; nothing was queued on the server |
| `code`, `safety` | a code made here; the safety code of a pairing |
| `contact`, `item`, `setting`, `log`, `id`, `version`, `module`, `meaning` | one line of a list |
| `warning` | something to know that did not stop it |
| `end` | always the last line; after an error it has all of it |

**Pairing without a person.** `contact/invite` and `contact/join` print the event `safety` with this device's safety code, and then read the *other* device's code from stdin. Fetch that one over a channel you trust, such as SSH. If it differs, nothing is saved and the exit status is 79. A plain `y` is not accepted from a script.

```sh
delta-t contact/invite --name bob --json                        # prints the event "code"
delta-t contact/join 203.0.113.7 --name alice --psk-file code --json
```

**Console scripts.** `delta-t console FILE`, or console commands on stdin, are done line by line without questions. The first error ends the script with its exit status, and the line number is shown. `#` starts a comment.

`.github/scripts/cli-test.sh` is a complete example: two devices pair, send, serve and collect.

### Errors

```
$ delta-t send notes.txt --to alice
delta-t: transfer/send: notes.txt: No such file or directory
         errno 2 (ENOENT), MPCP_ERR_IO (-5), Delta-T.c:12743
$ echo $?
66
```

The first line says which module failed, on what, and why. The second has the system's error, Delta-T's own code and the line of `Delta-T.c` that reported it. A `hint:` line follows when there is something to do about it. With `--json`, the event `end` has the same in the fields `where`, `message`, `errno`, `errno_name`, `code`, `source` and `hint`.

The exit status follows BSD's `sysexits.h`; `delta-t errors` lists every status and code, `delta-t errors 75` explains one.

| status | |
|---|---|
| 0 | done |
| 64 | the command line is wrong |
| 65 | a value is not usable: a weak or mistyped code |
| 66 | a file or folder named is not there |
| 67 | no such contact, or it is not paired |
| 68 | an address could not be resolved |
| 69 | the port is taken, no network, or the system lacks something |
| 70 | a fault in Delta-T itself, or a failed self-test |
| 71 | no memory, or the session could not be sandboxed |
| 73 | no disk space, here or on the other side |
| 74 | reading or writing failed |
| 75 | no answer, or the other side stopped: try again |
| 76 | the other side is not a matching Delta-T |
| 77 | permission denied |
| 78 | the settings or contacts file cannot be used |
| 79 | data was forged or changed: someone may be interfering |
| 130 | stopped with Ctrl-C or `kill` |

### Command-line reference

```
delta-t                                  the console
delta-t console FILE                     console commands from a file
delta-t help [MODULE]
delta-t send [PATH] --to PEER            file or folder; no PATH = pick one
delta-t recv [--from PEER] [--out DIR]   default: any paired contact, into the download folder
delta-t code                             make a one-time code
delta-t pair --invite [--address ADDR] | --join ADDR
delta-t contacts                         contact/add, contact/address, contact/remove change them
delta-t serve
delta-t inbox | outbox
delta-t release ITEM [--into DIR]        ITEM = its number, or CONTACT/NAME
delta-t offer PATH --to CONTACT
delta-t log [--tail N | --verify]
delta-t config/show [KEY] | config/set KEY VALUE | config/unset KEY
delta-t id | version | errors [CODE] | test [--full] | bench

For all:       --json | --quiet
For sessions:  --port N  --profile default|fast|stealth|lan  --timeout SECONDS
               --psk-file FILE  --no-stun  --open-firewall
```

The command lines of earlier versions (`inbox --release N`, `--test`, `--selftest`, `--bench`, ...) still work.

### Configuration

`delta-t config/show` lists the settings, `config/set KEY VALUE` checks one and saves it to `~/.config/mpcp/mpcp.conf`, `config/unset KEY` goes back to the default. The file can also be edited by hand: one `key = value` per line, `#` for comments. The `profile` line is applied first, and the other lines adjust it. `--profile` on the command line replaces the file's profile.

| key | meaning |
|-----|---------|
| `profile` | `default`, `fast`, `stealth` or `lan` |
| `download_dir` | where received files go (default `~/Downloads`; without that folder, `~/Delta-T/received`) |
| `file_picker` | `window` (file chooser window on a desktop, default) or `terminal` |
| `port_base` | local UDP port (default 10000) |
| `upnp_permanent` | accept a router forward that never expires if the router offers no other (default off) |
| `nat_mode` | `auto` (STUN + UPnP) or `direct` (LAN only) |
| `rate_limit_kbps` | send-rate cap in KB/s, 0 = unlimited |
| `slow_mode` | jitter the pacing (stealth) |
| `ghost_chunks_enabled`, `ghost_chunk_min`, `ghost_chunk_max` | decoy packets per 1000 data packets |
| `pad_traffic` | Padmé size padding (default on) |
| `stun` | ask public STUN servers for your IPv4 address (default on; off in `stealth`) |
| `zstd_level` | compression level |
| `tripwire`, `canary_log` | interception tripwire and its log file |
| `auth_mode`, `auth_keydir` | `ed25519` = paired contacts only; identity key directory |
| `psk_min_entropy` | minimum one-time code strength in bits (default 60; can be raised, not lowered) |
| `server_dir` | server inbox/outbox root (default `~/Delta-T`) |
| `log_file` | transaction log (default `~/.config/mpcp/transfers.log`) |

On Windows, `~` is your user folder (`%USERPROFILE%`), so the settings live in `%USERPROFILE%\.config\mpcp`.

Other files:
- `~/.config/mpcp/contacts`: contacts and pair secrets, mode 0600.
- `~/.config/mpcp/keys/`: this device's Ed25519 identity.
- One-time codes are never read from the config file. `--psk-file FILE` reads one from the first line of FILE.

### Security notes

- **What a sniffer sees.**
  - Fixed-size random-looking UDP datagrams between two addresses, plus the timing and total volume.
  - It does not see file names, types or exact sizes, and cannot tell handshake, data, acknowledgements and decoys apart.
- **Offline attacks.** Paired sessions have nothing to brute-force offline: the outer key is the 256-bit pair secret. One-time code sessions rely on Argon2id plus a 64-bit generated code.
- **Versions.** Both sides must run the same protocol version: 5 for transfers, 6 for pairing. An older peer is recognised and reported.
  - Pairing changed with version 6. A device with an older Delta-T cannot pair with a newer one: the newer one says so within seconds, the older one only when it gives up. Update both, then pair with a new code.
  - Contacts paired before stay valid, and transfers between older and newer devices work.
- **Pairing.** Pairing is the one step a man-in-the-middle could target. Comparing the safety code defeats that, so do it. In the terminal the question defaults to *no*: only a typed `y`, or the other device's safety code, saves the contact. A script has to give that code.
  - This holds even if the one in between knows the pairing code. Each device first commits to its key and a random number, and shows them only once it has the other's commitment. So nobody can search for values that make the two safety codes match: there is one blind guess per pairing, 1 in 1,000,000,000,000. Values that do not fit their commitment end the pairing.
  - Before version 6 the codes could be forced to match by someone who knew the pairing code. If you sent such a code over a channel that others could read, pair that contact again.
- **Replays.** Each packet's counter is inside the encryption and accepted once. Each handshake carries the sender's clock time inside its signature, and a handshake older than one already seen from that key is refused. If a device's clock is set back, a long-running server refuses it until restarted; the error says so.
- **What a stranger on the network can do.** Send packets. Without the code or the pair secret nothing decrypts, so they are dropped unread. A server answers nobody but its contacts, from their stored addresses. A recorded handshake played to a server holds it for about a second.
- **What the other side of a transfer can do.** Only send the file it announced:
  - the name is cleaned (no `/`, `..`, control characters, invisible or direction-changing characters, Windows device names);
  - writing stops at the announced size, compressed or not;
  - a file that would leave less than 5 % of the disk (at most 1 GiB) free is refused before it starts;
  - folders unpack with no links, no `..`, no absolute paths and no executable bits;
  - in server mode everything stays locked (mode 000) until you release it.
- **Confinement (Linux 5.19 and later, Landlock).** Each session, in the terminal and in the desktop app, runs in a process of its own (the same program, started as `--worker`), confined before it reads anything from the network.
  - It can change only the receive folder (or the server's inbox and outbox) and the notes on interrupted transfers in `~/.config/mpcp/resume`. It can read only those and what it sends. It cannot open the identity key, the contacts, the settings or the log, and it can start no program.
  - The main program keeps the log, the contacts, name lookups, the firewall rule and the router forward. It checks everything the session process reports, and undoes the rule and the forward even if that process is killed.
  - Without Landlock (an older kernel, or Windows) transfers work the same, and each session says that it is not sandboxed. If Landlock is there but a step of it fails, the session does not start.
  - A receive folder that contains Delta-T's own files, such as your whole home folder, puts them within the session's reach. Delta-T warns about it.
  - The session process holds the keys of its own session in memory; a server's holds this device's identity key and the pair secrets of the contacts it serves. Whoever takes it over can use those, but cannot read any other secret.
  - It does not stop talking to other programs over local sockets.
  - The desktop app takes addresses, results and file locations only from what the main program has checked, never from text the session process prints.
- **Helpers run as root.** Opening the firewall uses `sudo` or `pkexec` with tools from the system folders only (`/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`), never from `PATH`.
- **Windows.** DLLs are never loaded from the current folder; heap corruption ends the program; received files are marked as coming from another computer.
- **The log chain.** It shows that a line was changed, removed or inserted, unless whoever edited it recomputed every chain value after it. Lines cut from the end are not detected. Anyone with full access to your account could rewrite it consistently, so keep a copy elsewhere if it must serve as evidence.
- **Released files.** Release files only from people you trust, and scan them before opening.

### Limits

- **Symmetric or carrier-grade NAT on both sides (IPv4).** Common on mobile carriers. A direct IPv4 path cannot be punched without a third party. Use IPv6 if both sides have it, otherwise a port forward or UPnP on one side.
- **IPv6 router firewalls.** Most home routers block unsolicited inbound IPv6. For one-off transfers, both sides enter each other's address so both punch. For server mode, allow the port in the router.
- **Changing IP addresses.** Server mode checks the stored address. Store a dynamic-DNS hostname for contacts whose IP changes.

---

## License

AGPL-3.0. See `LICENSE` and `NOTICE`.
