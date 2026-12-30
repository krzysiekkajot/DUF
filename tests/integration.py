#!/usr/bin/env python3
"""Runs the real program on localhost with simulated WireGuard packets.

mac1 is calculated with Python's own BLAKE2s, and cookies are decrypted with the
separate implementation below, so both check the C code independently.
"""
import base64, hashlib, os, re, signal, socket, struct, subprocess, sys, tempfile, time

BIN = sys.argv[1]
SERVER, DUMMY, PEER, SERVER2, DUMMY2 = (bytes([n]) * 32 for n in range(1, 6))


def chacha(key, last, add=True):
    s = list(struct.unpack("<4I", b"expand 32-byte k") + struct.unpack("<8I", key)
             + struct.unpack("<4I", last))
    start = s[:]
    def rot(x, n):
        return (x << n | x >> (32 - n)) & 0xffffffff
    def quarter(a, b, c, d):
        for x, y, z, n in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            s[x] = (s[x] + s[y]) & 0xffffffff
            s[z] = rot(s[z] ^ s[x], n)
    for _ in range(10):
        for i in range(4):
            quarter(i, 4 + i, 8 + i, 12 + i)
        for i in range(4):
            quarter(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4)
    if add:
        s = [(a + b) & 0xffffffff for a, b in zip(s, start)]
    return struct.pack("<16I", *s)


def open_cookie(key, nonce, aad, sealed):
    """XChaCha20-Poly1305 decryption of a 16-byte cookie with 16-byte aad."""
    h = chacha(key, nonce[:16], add=False)
    sub, n = h[:16] + h[48:], bytes(4) + nonce[16:]
    otk = chacha(sub, bytes(4) + n)
    r = int.from_bytes(otk[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    acc = 0
    for block in (aad, sealed[:16], struct.pack("<QQ", 16, 16)):
        acc = (acc + int.from_bytes(block + b"\1", "little")) * r % (2**130 - 5)
    tag = (acc + int.from_bytes(otk[16:32], "little")) % 2**128
    assert tag.to_bytes(16, "little") == sealed[16:], "bad cookie tag"
    return bytes(a ^ b for a, b in zip(sealed, chacha(sub, struct.pack("<I", 1) + n)))[:16]


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def handshake(kind, sender, key, receiver=b""):
    size = {1: 148, 2: 92}[kind]
    body = bytes([kind, 0, 0, 0]) + sender + receiver
    body += os.urandom(size - 32 - len(body))
    mac_key = hashlib.blake2s(b"mac1----" + key).digest()
    return body + hashlib.blake2s(body, key=mac_key, digest_size=16).digest() + bytes(16)


def data(receiver, size=100):
    return bytes([4, 0, 0, 0]) + receiver + os.urandom(size - 8)


class Peer:
    def __init__(self, port):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", 0))
        self.duf = ("127.0.0.1", port)
        self.id = self.home_id = b""

    def send(self, packet):
        self.s.sendto(packet, self.duf)

    def expect(self, packet):
        self.s.settimeout(3)
        got, addr = self.s.recvfrom(65535)
        assert got == packet, "wrong packet"
        assert addr == self.duf, "wrong source address"

    def expect_nothing(self):
        self.s.settimeout(0.2)
        try:
            self.s.recvfrom(65535)
        except TimeoutError:
            return
        raise AssertionError("unexpected packet")


class Duf:
    def __init__(self, folder):
        self.port = free_port()
        self.folder = folder
        self.state = os.path.join(folder, "state.bin")
        self.conf = os.path.join(folder, "duf.conf")
        with open(self.conf, "w") as f:
            f.write(f"[duf]\nlisten = 127.0.0.1:{self.port}\n"
                    f"state_file = {self.state}\n")
            for name, key, dummy in (("home", SERVER, DUMMY),
                                     ("office", SERVER2, DUMMY2)):
                f.write(f"[server {name}]\n"
                        f"server_key = {base64.b64encode(key).decode()}\n"
                        f"dummy_key = {base64.b64encode(dummy).decode()}\n")

    def start(self):
        self.log = open(os.path.join(self.folder, "log"), "a+")
        self.log.seek(0, os.SEEK_END)
        at = self.log.tell()
        self.p = subprocess.Popen([BIN, "--config", self.conf],
                                  stdout=self.log, stderr=self.log)
        for _ in range(100):
            self.log.seek(at)
            text = self.log.read()
            if "started on" in text:
                return text
            assert self.p.poll() is None, text
            time.sleep(0.05)
        raise AssertionError("did not start: " + text)

    def stop(self, sig=signal.SIGTERM):
        self.p.send_signal(sig)
        code = self.p.wait(5)
        self.log.close()
        return code

    def memory_kb(self):
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(self.p.pid)])
        return int(out)


def heartbeat(home, dummy=DUMMY):
    """A dummy handshake from a new address: DUF asks for proof, home answers."""
    first = handshake(1, os.urandom(4), dummy)
    home.send(first)
    home.s.settimeout(3)
    reply, addr = home.s.recvfrom(65535)
    assert addr == home.duf and len(reply) == 64
    assert reply[:4] == bytes([3, 0, 0, 0]) and reply[4:8] == first[4:8]
    key = hashlib.blake2s(b"cookie--" + dummy).digest()
    cookie = open_cookie(key, reply[8:32], first[116:132], reply[32:])
    second = handshake(1, os.urandom(4), dummy)[:132]
    second += hashlib.blake2s(second, key=cookie, digest_size=16).digest()
    home.send(second)
    time.sleep(0.1)
    return first, second


def connect(client, home, server=SERVER):
    client.id, client.home_id = os.urandom(4), os.urandom(4)
    first = handshake(1, client.id, server)
    client.send(first)
    home.expect(first)
    answer = handshake(2, client.home_id, PEER, client.id)
    home.send(answer)
    client.expect(answer)


def exchange(client, home):
    for size in (32, 100, 1452):
        up, down = data(client.home_id, size), data(client.id, size)
        client.send(up)
        home.expect(up)
        home.send(down)
        client.expect(down)


def main():
    with tempfile.TemporaryDirectory() as folder:
        duf = Duf(folder)
        assert "starting empty" in duf.start()
        home = Peer(duf.port)
        clients = [Peer(duf.port) for _ in range(6)]

        # A client before home is known: dropped, a retry works.
        clients[0].send(handshake(1, os.urandom(4), SERVER))
        home.expect_nothing()
        recorded = heartbeat(home)
        for client in clients:
            connect(client, home)
        for client in clients:
            exchange(client, home)
        print("  six clients ok")

        # Home starts a handshake: every client gets it, one answers.
        hid, cid = os.urandom(4), os.urandom(4)
        first = handshake(1, hid, PEER)
        home.send(first)
        for client in clients:
            client.expect(first)
        answer = handshake(2, cid, SERVER, hid)
        clients[2].send(answer)
        home.expect(answer)
        clients[2].id, clients[2].home_id = cid, hid
        exchange(clients[2], home)
        print("  handshake from home ok")

        # A second server with its own client, through the same port.
        office = Peer(duf.port)
        worker = Peer(duf.port)
        heartbeat(office, DUMMY2)
        connect(worker, office, SERVER2)
        exchange(worker, office)
        exchange(clients[0], home)
        first = handshake(1, os.urandom(4), PEER)
        office.send(first)
        worker.expect(first)
        clients[0].expect_nothing()
        home.expect_nothing()
        print("  two servers ok")

        # A stranger changes nothing.
        stranger = Peer(duf.port)
        stranger.send(handshake(1, os.urandom(4), PEER))
        stranger.send(data(os.urandom(4)))
        stranger.send(os.urandom(500))
        stranger.send(b"")
        home.expect_nothing()
        exchange(clients[0], home)
        print("  stranger ignored ok")

        # Recorded heartbeats sent from another address do not take over.
        for packet in recorded:
            stranger.send(packet)
            stranger.s.settimeout(3)
            assert len(stranger.s.recvfrom(65535)[0]) == 64
        exchange(clients[0], home)
        stranger.expect_nothing()
        print("  replayed heartbeat ignored ok")

        # Crash: connections continue without a new handshake.
        time.sleep(1.3)
        assert os.stat(duf.state).st_mode & 0o777 == 0o600
        duf.stop(signal.SIGKILL)
        assert "state loaded" in duf.start()
        for client in clients:
            exchange(client, home)
        exchange(worker, office)
        print("  crash and restart ok")

        # Home gets a new address.
        home = Peer(duf.port)
        heartbeat(home)
        time.sleep(0.1)
        exchange(clients[1], home)
        assert duf.stop() == 0
        assert "state loaded" in duf.start()
        exchange(clients[1], home)
        print("  new home address and normal stop ok")

        # A damaged state file does not prevent startup.
        assert duf.stop() == 0
        with open(duf.state, "r+b") as f:
            f.seek(20)
            f.write(b"broken")
        assert "damaged" in duf.start()
        heartbeat(home)
        connect(clients[0], home)
        exchange(clients[0], home)
        print("  damaged state file ok")

        # A flood does not increase memory use.
        def flood(count):
            for i in range(count):
                stranger.send(handshake(1, os.urandom(4), SERVER) if i % 2
                              else os.urandom(200))
                if i % 50 == 0:
                    time.sleep(0.001)
        flood(5000)
        before = duf.memory_kb()
        flood(30000)
        after = duf.memory_kb()
        assert after - before < 1024, f"memory grew: {before} -> {after} KB"
        time.sleep(0.3)
        home.s.setblocking(False)
        try:
            while True:
                home.s.recvfrom(65535)
        except BlockingIOError:
            pass
        connect(clients[0], home)
        exchange(clients[0], home)
        print(f"  flood ok, memory {before} -> {after} KB")

        # A port in use and a bad config are clear errors.
        busy = subprocess.run([BIN, "--config", duf.conf], capture_output=True, text=True)
        assert busy.returncode == 1 and "cannot open" in busy.stdout
        assert duf.stop() == 0
        with open(duf.conf, "a") as f:
            f.write("nonsense = 1\n")
        bad = subprocess.run([BIN, "--config", duf.conf], capture_output=True, text=True)
        assert bad.returncode == 2 and re.search(r"line 10: unknown setting in a server section", bad.stdout)
        print("  error messages ok")
    print(f"integration tests ok ({BIN})")


main()
