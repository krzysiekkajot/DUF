# DUF (dummyUDPforwarder) specification

Status: draft 4 (multiple servers), 2026-12-30. Implemented in this repository; tested on macOS with simulated packets, not yet on Linux or with real WireGuard.

## 1. Purpose

OPNsense runs a WireGuard server at home but has no public IP. DUF runs on a server with a public IP and passes WireGuard packets between the clients and OPNsense through **one public UDP port**.

```
phone / laptop / router ──UDP──> [ DUF, server-ip:51820 ] <──UDP── OPNsense
```

Both sides connect out to DUF. No port is opened at home.

One DUF can serve several WireGuard servers through the same port, for example OPNsense at home and another one at an office. A client chooses its server simply by the server's public key in its own configuration. This spec says "OPNsense", but any WireGuard server works.

### Goals

- One public UDP port; no root needed if it is above 1023.
- DUF never holds a private key and cannot decrypt traffic.
- Adding a client needs no change on DUF.
- A DUF crash interrupts traffic for about a second.
- Written in C with static memory only: memory use is fixed when DUF is compiled.

### Out of scope for version 1

- Direct client-to-OPNsense traffic (NAT hole punching).
- SSH or any TCP transport.
- IPv6, traffic between two servers, protocols other than WireGuard.
- Following a client's address change in the middle of a session (see section 9).

## 2. Terms

| Term | Meaning |
|---|---|
| server | one WireGuard server behind NAT, with its own server key and dummy key |
| home | the server side of a session, as opposed to the client side |
| home address | public IP and port from which OPNsense's packets reach DUF; assigned by NAT and may change |
| session ID | 4-byte number each side picks for every handshake; sent unencrypted |
| server key | public key of the WireGuard instance on OPNsense |
| dummy key | public key of a peer that never connects; used only to recognise OPNsense |
| `mac1` | handshake checksum calculated from the recipient's public key |
| cookie | 16 bytes that DUF sends to an address to check that the sender really receives packets there |
| `mac2` | second handshake checksum, calculated with the cookie |

## 3. WireGuard packets

Byte offsets start at 0. Byte 0 is the type; bytes 1–3 are zero.

| Type | Packet | Length | Sender ID | Receiver ID | `mac1` |
|---|---|---|---|---|---|
| 1 | handshake start | exactly 148 | 4–7 | none | 116–131 |
| 2 | handshake reply | exactly 92 | 4–7 | 8–11 | 60–75 |
| 3 | cookie reply | exactly 64 | none | 4–7 | none |
| 4 | data / keepalive | 32 or more | none | 4–7 | none |

`mac1` check, where `public_key` is the raw 32-byte key:

```
mac_key = BLAKE2s-256("mac1----" || public_key)
mac1    = BLAKE2s-128(key = mac_key, packet without its last 32 bytes)
```

`mac_key` is calculated once at startup for each of the two keys.

## 4. State

- **`servers`**: fixed array of `MAX_SERVERS` entries (default 8). Each has its keys and its `home_addr`: the IP and port of that server, or unknown.
- **`sessions`**: session ID → server, side (`home` or `client`), address (clients only), time of the handshake. All servers share this table.

Rules:

- An entry expires 300 seconds after its handshake. Data packets do not extend it, because active sessions make a new handshake about every 2 minutes.
- Entries for `home` do not store an address. DUF always uses the current `home_addr` of the entry's server.
- The table is a fixed array of `MAX_SESSIONS` entries (default 1024), set at compile time. It takes about 24 KB.
- A new entry uses a free or expired slot. If there is none, it replaces the entry with the oldest handshake.
- Lookup is a simple scan of the array, which is fast enough at this size.
- Times in memory use the monotonic clock, so changing the system time has no effect.
- If a sender ID is already in the table with a different server, side or address, the packet is dropped. The sender retries with a new ID.

## 5. Packet handling

DUF never changes a packet it forwards. It sends everything from its one public socket, so both sides always see `server-ip:51820`.

### 5.1 Every packet

Drop it if the type, bytes 1–3 or the length do not match section 3. **The length is checked before any other field is read.** Also drop it if the source port is 0, because it cannot be answered.

### 5.2 Type 1: handshake start

Check rules 1 and 2 for every server, then rule 3, then rule 4:

1. **`mac1` matches a server key:** it is from a client of that server.
   Save the sender ID as `client` with the source address. Send the packet to `home_addr`, or drop it if that is unknown.
2. **`mac1` matches a dummy key:** it is a heartbeat from that server.
   If the source is already `home_addr`, nothing changes. If it is a new address, it must be proven first (section 5.6); then set `home_addr` to it. If another server had the same address, NAT has reassigned it, so that server's address becomes unknown. Never forward the packet.
3. **Source is the `home_addr` of a server:** it is starting a handshake with a real client.
   Save the sender ID as `home`. Send a copy to each different address of **that server's** clients. Only the right client answers.
4. **Anything else:** drop.

Only rule 2 may change `home_addr`. In the rest of section 5, `home_addr` means the address of the session's server, and every saved ID keeps that server.

### 5.3 Type 2: handshake reply

Look up the receiver ID. Drop the packet if it is unknown.

- **Receiver is `client`:** the sender is OPNsense. Save the sender ID as `home` and send the packet to the client's address.
- **Receiver is `home`:** the sender is a client. Save the sender ID as `client` with the source address and send the packet to `home_addr`.

### 5.4 Types 3 and 4: cookie reply and data

Look up the receiver ID and send the packet to its address. Drop it if the ID or address is unknown.

### 5.5 No queueing

DUF never holds packets for later. WireGuard retries handshakes itself, about every 5 seconds.

### 5.6 Proving a new OPNsense address

`mac1` alone does not stop **replay**: someone who can see the traffic could record a dummy handshake and send it from their own address. DUF therefore uses WireGuard's own cookie mechanism before it accepts a new address:

1. A dummy handshake arrives from a new address without a valid `mac2`. DUF answers with a cookie reply (type 3) and changes nothing.
2. OPNsense decrypts the cookie and uses it to calculate `mac2` in its next dummy handshake, about 5 seconds later.
3. DUF checks `mac2`. If it is correct, the address is accepted.

A recorded packet cannot pass, because the cookie depends on the IP and port. Details:

```
cookie     = BLAKE2s-128(key = secret, "c" || fingerprint || IP || port || period)
nonce      = BLAKE2s-192(key = secret, "n" || counter)
cookie_key = BLAKE2s-256("cookie--" || dummy public key)
encrypted  = XChaCha20-Poly1305(cookie_key, nonce, cookie, additional data = mac1)
mac2       = BLAKE2s-128(key = cookie, packet without its last 16 bytes)
```

- Cookie reply: type 3, three zero bytes, receiver ID (4), nonce (24), encrypted cookie with tag (32).
- `fingerprint` is the BLAKE2s-64 of the server key followed by the dummy key. It makes the cookie valid for one server only.
- `secret` is 32 random bytes, new at every start and never saved. DUF does not start without them.
- `period` is the monotonic time divided by 120 seconds. The current and previous periods are accepted.
- The cookie is recalculated when needed, so an unproven address uses no memory.
- The reply (64 bytes) is smaller than the request (148), so it cannot be used to amplify an attack.

**Clients are not challenged.** WireGuard answers a cookie only at its next attempt, so every new connection or network change would take about 5 seconds longer. The gain would be small: OPNsense itself rejects replayed client handshakes.

## 6. Saved state

DUF saves the servers' addresses and `sessions` so that a restart does not interrupt connections.

- Location: `/run/duf/state.bin`. It is in RAM, survives a DUF crash, and is lost on reboot.
- Written within 1 second of a change, at most once per second, and on normal shutdown.
- Written to a temporary file in the same directory and then renamed. Permissions `0600`.
- A failed write is logged and does not stop forwarding.

### 6.1 File format

Fields are written one by one, never as a raw copy of a C struct. Numbers are little-endian; IP addresses, ports and session IDs keep the byte order they have in packets.

| Part | Offset | Size | Content |
|---|---|---|---|
| Header (16 bytes) | 0 | 4 | `DUFS` |
| | 4 | 2 | format version, `2` |
| | 6 | 2 | number of session entries |
| | 8 | 1 | number of servers |
| | 9 | 7 | zero |
| Server (16 bytes each) | 0 | 8 | fingerprint (section 5.6) |
| | 8 | 4 | IPv4 address |
| | 12 | 2 | port |
| | 14 | 1 | `1` if the address is known, otherwise `0` |
| | 15 | 1 | zero |
| Entry (20 bytes each) | 0 | 4 | session ID |
| | 4 | 4 | client IPv4 address, zero for `home` |
| | 8 | 2 | client port, zero for `home` |
| | 10 | 1 | side: `1` = client, `2` = home |
| | 11 | 1 | server, as its position in this file |
| | 12 | 8 | handshake time, Unix seconds |
| End (16 bytes) | 0 | 16 | BLAKE2s-128 of everything before it |

With 1024 entries and 8 servers, the largest file is 20,640 bytes. The checksum finds damage; it does not protect against someone who can write to the file.

### 6.2 Loading

- Read the file into a static buffer. Reject it if the size, `DUFS`, version, number of entries, checksum or any field value is wrong.
- A rejected or missing file is logged, and DUF starts empty. It must never stop DUF from starting.
- Servers are matched by fingerprint, so their order in the configuration may change. Servers that are no longer configured, and their sessions, are skipped.
- Convert handshake times to the monotonic clock. Skip expired entries; treat a time in the future as now.
- If the file has more entries than `MAX_SESSIONS` or more servers than `MAX_SERVERS`, because DUF was rebuilt with smaller tables, reject it.

## 7. Configuration

INI file, path given with `--config`:

```ini
[duf]
listen = 0.0.0.0:51820
state_file = /run/duf/state.bin
session_ttl = 300
log_level = info

[server home]
server_key = <OPNsense public key, base64>
dummy_key = <its dummy public key, base64>

[server office]
server_key = <the other server's public key, base64>
dummy_key = <its own dummy public key, base64>
```

Each server has its own section. The name appears in the log, and may have 1–31 letters, digits, `-` and `_`.

Only `key = value` lines, section names, empty lines and lines starting with `#` are allowed. The file is read into a static 4 KB buffer; a larger file is an error. `listen` must be an IPv4 address, not a name. `session_ttl` must be 180–3600 seconds.

`MAX_SESSIONS` and `MAX_SERVERS` are not in this file, because they are set at compile time.

`listen`, at least one server, and both keys of every server are required. DUF exits with a clear error if a setting is unknown, a key is not 32 bytes, any key is used twice, or the port cannot be opened.

## 8. Logging

To standard output, collected by systemd:

- **info:** start, stop, state loaded, a server's address learned or changed
- **warning:** state file could not be read or written
- **debug:** new sessions, dropped packets and the reason

Every 5 minutes, if anything was dropped, log one line with the number of drops per reason. Never log a line per dropped packet at `info`, because a flood would fill the log. Never log keys or packet contents.

## 9. Expected behaviour in failures

Timings are estimates from WireGuard's standard timers.

| Event | Result |
|---|---|
| DUF crashes, state file is available | about 1 second of lost traffic |
| Server reboots, or state is lost | home address relearned in about 10 s, at most about 30 s; active clients recover about 15–20 s after DUF is back; idle routers with keepalive may take 2–3 minutes |
| OPNsense restarts | active clients recover in about 15–20 s once it is back; its address is relearned from the dummy |
| Home public IP or port changes | traffic towards OPNsense stops until OPNsense has proven the new address, usually about 10 s, at most about 30 s |
| Client packet arrives before OPNsense is known | dropped; the client retries |
| Client changes network | replies go to the old address until its next handshake, about 15 s if it is active |
| OPNsense or home internet is down | clients keep retrying and connect when it returns |

## 10. Security

- WireGuard on the clients and OPNsense provides all encryption and authentication. A wrong or hacked DUF can block connections and see IP addresses, times and traffic volume, but cannot read traffic or enter the VPN.
- **No private key may be stored on the server.**
- **The dummy key must not be published.** Anyone who has it can pretend to be OPNsense and interrupt connections. The server key should not be published either, because it lets someone fill the session table.
- The dummy's private key is never saved, so nobody can connect as the dummy.
- C does not prevent memory errors, and static memory does not stop buffer overflows. The length checks, tests and compiler protections in section 12 are therefore required, not optional.
- A recorded dummy handshake cannot take over the home address (section 5.6). Someone who can both see the traffic and fake OPNsense's previous address could still cause short interruptions.
- The only packet DUF creates itself is the cookie reply, and only for a handshake with a valid dummy `mac1`.

- Servers are separated by their keys: in normal operation, packets for one server are never sent to another. In rare cases (NAT gives one server's old address to another, or a session ID is reused after its entry is gone), a packet can go to the wrong side. The receiver cannot decrypt it and drops it. They do share the session table and the port, so a flood against one also affects the others.

## 11. Setup

### 11.1 Dummy key

Prints only the public key; the private key is discarded:

```bash
wg genkey | wg pubkey
```

### 11.2 OPNsense

Repeat this for every server, each with **its own** dummy key.

One WireGuard instance, for example `10.20.20.1/24`, with these peers:

| Peer | Endpoint | Keepalive | Allowed IPs |
|---|---|---|---|
| dummy | `server-ip:51820` | **25** | unused address, e.g. `10.20.20.254/32` |
| phone / laptop | `server-ip:51820` | off | its own address, e.g. `10.20.20.2/32` |
| router | `server-ip:51820` | off | its own address and the networks behind it |

Firewall: allow the VPN network to the LAN on the WireGuard interface, as needed.

OPNsense sees every client as coming from the server's IP, so clients can only be told apart by their VPN address.

### 11.3 Clients

- Peer public key: the server key
- Endpoint: `server-ip:51820`
- Allowed IPs: the VPN network and every network the client should reach
- Keepalive: 25 on routers and on devices that must be reachable while idle; otherwise off
- MTU: WireGuard's default; DUF adds nothing to packets

Networks behind the routers must not overlap with each other or the home LAN.

### 11.4 Server

Open the UDP port in the firewall. Put the configuration in `/etc/duf/duf.conf`, owned by root with permissions `0600`.

```ini
[Unit]
Description=DUF WireGuard UDP forwarder
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
LoadCredential=duf.conf:/etc/duf/duf.conf
ExecStart=/usr/local/bin/duf --config ${CREDENTIALS_DIRECTORY}/duf.conf
Restart=always
RestartSec=1
DynamicUser=yes
RuntimeDirectory=duf
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=restart
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET

[Install]
WantedBy=multi-user.target
```

`LoadCredential` needs systemd 247 or newer.

## 12. Implementation

### 12.1 Language and structure

- C11 and POSIX only. It runs on Linux and should also build on macOS for testing.
- One process, one socket, one `poll()` loop; no threads.
- `SIGTERM` and `SIGINT` only set a flag; the loop then saves the state and exits.
- A socket error on a single packet is counted and ignored, not fatal.

| File | Content |
|---|---|
| `core.c`, `core.h` | session table and packet handling (section 5); no sockets, files or clock calls |
| `aead.c`, `aead.h` | XChaCha20-Poly1305 encryption, written from RFC 8439 and draft-irtf-cfrg-xchacha |
| `state.c`, `state.h` | converting the state to and from bytes, reading and writing the file |
| `config.c`, `config.h` | configuration and base64 keys |
| `blake2s.c`, `blake2s.h` | BLAKE2s written from RFC 7693, checked against a published test vector and Python's `hashlib` |
| `main.c` | socket, loop, signals, logging |
| `tests/` | unit tests and fuzzing |

`core` takes a packet, its source address and the current time, and returns the list of destinations. This makes it testable without a network.

### 12.2 Static memory rules

- No `malloc`, `calloc`, `realloc`, `free`, `alloca` or variable-length arrays, and no recursion.
- No library functions that may allocate memory: no `fopen` and other `FILE` functions, `printf`, `getaddrinfo` or `syslog`. Use `open`, `read`, `write` and `inet_pton`. `snprintf` into a fixed buffer is allowed for simple numbers and strings.
- Large buffers are `static`, not on the stack.
- The C library may still allocate for itself before `main`; the rules cover DUF's own code.

| Constant | Default | Use |
|---|---|---|
| `MAX_SESSIONS` | 1024 | session table and destination list |
| `MAX_SERVERS` | 8 | servers |
| `PACKET_BUF_SIZE` | 65536 | one packet; DUF handles one at a time |
| `CONFIG_BUF_SIZE` | 4096 | configuration file |
| `STATE_BUF_SIZE` | calculated from `MAX_SESSIONS` and `MAX_SERVERS` | state file |

`MAX_SESSIONS` can be changed when building, for example with `-DMAX_SESSIONS=256`. `_Static_assert` limits it to 16–65535, and `MAX_SERVERS` to 1–255. Each handshake uses two entries, one per side, and an active client has up to about three handshakes in the table, so allow **at least 8 entries per client**.

### 12.3 Safe code

- Read multi-byte fields with `memcpy` or byte by byte, never by casting the packet to a struct.
- Every array access has a checked index, and every copy a checked length.
- Normal build: `-std=c11 -O2 -Wall -Wextra -Wconversion -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE`, linked with `-pie -Wl,-z,relro,-z,now` on Linux.
- Test build: AddressSanitizer and UndefinedBehaviorSanitizer.

## 13. Similar projects

Checked on 2026-12-30, from their READMEs only.

| | [wpex](https://github.com/weiiwang01/wpex) | [mwgp](https://github.com/apernet/mwgp) | DUF |
|---|---|---|---|
| Purpose | relay for WireGuard peers behind NAT | several WireGuard servers on one UDP port | relay for WireGuard servers behind NAT |
| Language | Go | Go | C, static memory |
| Finds the receiver by session ID | yes | yes | yes |
| Keys needed | none, or public keys as an allow list | the server's private key | public keys only |
| Client handshake start goes to | all known endpoints | the configured server | the right server only |
| Finds a server behind NAT | yes | no, uses configured addresses | yes, by the dummy peer |
| Replay protection | cookie, with the allow list | not checked | cookie, for server addresses |
| Saves its table | not mentioned | yes | yes |
| Licence | GPL-3.0 | MIT | MIT |

wpex is the closest and a good alternative if DUF is not needed for its own sake.

The idea of a relay checking new addresses with a WireGuard cookie comes from wpex's README. No code was taken from either project, and their source was not used. The implementation follows WireGuard's public protocol description.

## 14. Acceptance tests

### Automated

1. A client handshake start is forwarded to home, and the reply reaches that client.
2. Data goes to the right side in both directions with six clients, two of them on the same IP with different ports.
3. A dummy handshake sets and updates `home_addr` and is not forwarded.
4. A handshake start from home reaches every known client address once, and the reply returns to home.
5. A dummy handshake from a new address is challenged. A recorded one sent from another address never changes `home_addr`.
6. A handshake start with an unknown `mac1` from another address is dropped and does not change `home_addr`.
7. Packets with a wrong type or length, or an unknown receiver ID, are dropped.
8. A client packet before home is known is dropped, and a later retry succeeds.
9. Entries expire after the TTL. When the table is full, a new entry replaces the oldest one.
10. After a restart with a state file, data passes without a new handshake.
11. A missing, empty, shortened or damaged state file does not prevent startup.
12. BLAKE2s passes published test vectors, and `mac1` matches a handshake captured from real WireGuard.
13. All tests pass with AddressSanitizer and UndefinedBehaviorSanitizer.
14. Fuzzing packet handling, state loading and configuration for at least 10 minutes each finds no errors.
15. `nm -u` on DUF's own object files shows no memory allocation functions or other functions banned in section 12.2.
16. Memory use stays the same during a flood of valid and invalid packets.
17. With two servers, each client reaches only its own server, a handshake from a server reaches only its own clients, and a cookie for one server is not accepted for the other.
18. State is loaded correctly after servers are reordered or removed in the configuration.

### With real devices

1. **Check first:** with only the dummy peer configured, `tcpdump` on the server shows a 148-byte packet from OPNsense at least every 30 seconds for 10 minutes. The design depends on this.
2. A phone on mobile data connects and opens a page on the LAN.
3. Two clients work at the same time, and one can reach a network behind a router.
4. `systemctl kill -s SIGKILL duf` during a download: it continues after a short pause.
5. Restart OPNsense and then reboot the server: everything reconnects without manual steps.
6. Measure speed through DUF and compare it with the server's and home connection's limits.

## 15. Decisions to confirm

| Decision | Chosen here | Alternative |
|---|---|---|
| Public ports | one, with the dummy key | two; the port shows the direction, but the second port is used up |
| Number of servers | 8 | set with `MAX_SERVERS` when building |
| Language | C11, static memory only (decided) | none |
| Table size | 1024 entries, enough for about 128 clients | 256 entries, enough for about 32 clients |
| State file | `/run`, lost on reboot | `/var/lib/duf/state.bin`, survives a reboot but keeps client IPs on disk |
