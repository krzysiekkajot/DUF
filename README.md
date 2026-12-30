# DUF (dummyUDPforwarder)

Passes WireGuard packets between clients and one or more WireGuard servers that
have no public IP, through one public UDP port. It holds no private keys and cannot
decrypt traffic. Written in C11 with static memory only.

    client ──UDP──> [ DUF, public IP ] <──UDP── WireGuard server behind NAT

DUF recognises each WireGuard server by a **dummy peer**: a peer on that server
that never connects, with DUF as its endpoint and a 25-second keepalive.

Design and packet handling: [DUF-spec.md](DUF-spec.md).

## Status

Experimental. The automated tests pass on macOS, but DUF has not yet been tested
on Linux or with a real WireGuard server. It contains its own implementations of
BLAKE2s and XChaCha20-Poly1305, which have not been independently audited.

## Build and test

    make                      # build/duf
    make MAX_SESSIONS=256     # smaller table; run "make clean" first
    make -j3 test             # unit and integration tests (needs Python 3)
    make fuzz FUZZ_SECONDS=600

## Install (Linux with systemd 247 or newer, as root)

    make && make install
    install -d -m 0755 /etc/duf
    install -m 0600 dist/duf.conf.example /etc/duf/duf.conf   # then edit it
    install -m 0644 dist/duf.service /etc/systemd/system/duf.service
    systemctl daemon-reload && systemctl enable --now duf

Open the UDP port in the firewall. If the server has several public IPs, set
`listen` to the one the clients use.

## WireGuard servers

Do this on every server, each with its own dummy key, and give each one a
`[server NAME]` section in the configuration. Clients all use the same endpoint;
the server's public key in their configuration selects the server.

Print a public key for the dummy peer; its private key is discarded:

    wg genkey | wg pubkey

Add it as a peer with endpoint `public-ip:51820`, keepalive 25 and an unused
allowed IP. Put the same key in `dummy_key`, and do not publish it. Give the
other peers the same endpoint, without keepalive.

## Similar projects

[wpex](https://github.com/weiiwang01/wpex) and
[mwgp](https://github.com/apernet/mwgp) solve similar problems. The idea of
checking new addresses with a WireGuard cookie comes from wpex; no code was
copied. See section 13 of the spec for a comparison.

## License

[MIT](LICENSE).

DUF is not affiliated with or endorsed by the WireGuard project. WireGuard is a
registered trademark of Jason A. Donenfeld.
