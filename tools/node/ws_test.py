import base64
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
ADDR_A = "aa" * 20
ADDR_B = "bb" * 20
SENDER = "10" * 20
TOPIC_A = "11" * 32
TOPIC_B = "22" * 32


def rlp_bytes(data):
    if len(data) == 1 and data[0] < 0x80:
        return data
    if len(data) < 56:
        return bytes([0x80 + len(data)]) + data
    length = len(data).to_bytes((len(data).bit_length() + 7) // 8, "big")
    return bytes([0xB7 + len(length)]) + length + data


def rlp_uint(value):
    if value == 0:
        return b"\x80"
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return rlp_bytes(raw)


def rlp_list(items):
    body = b"".join(items)
    if len(body) < 56:
        return bytes([0xC0 + len(body)]) + body
    length = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([0xF7 + len(length)]) + length + body


def deposit_tx(source_id, to_hex, log_size):
    source = source_id.to_bytes(32, "big")
    sender = bytes.fromhex(SENDER)
    to = bytes.fromhex(to_hex)
    calldata = log_size.to_bytes(32, "big")
    encoded = rlp_list([
        rlp_bytes(source),
        rlp_bytes(sender),
        rlp_bytes(to),
        rlp_uint(0),
        rlp_uint(0),
        rlp_uint(5_000_000),
        rlp_uint(0),
        rlp_bytes(calldata),
    ])
    return (b"\x7e" + encoded).hex()


def emitter_bytecode(topic_hex):
    return "43" + "7f" + topic_hex + "5f35" + "5f" + "a2" + "00"


def write_replay_chain(path, block_count, log_size=32, logs_per_block=1, both_contracts=True):
    lines = [
        f"code {emitter_bytecode(TOPIC_A)}",
        f"code {emitter_bytecode(TOPIC_B)}",
        f"account {ADDR_A} {'00' * 32} 0 @0",
        f"account {ADDR_B} {'00' * 32} 0 @1",
        f"account {SENDER} {'00' * 24}00000000000000ff 0 -",
    ]
    tx_seq = 1
    base_ts = 1_740_000_000
    for i in range(1, block_count + 1):
        parent_hash = (i - 1).to_bytes(32, "big").hex()
        prevrandao = i.to_bytes(32, "big").hex()
        beacon = (i + 1000).to_bytes(32, "big").hex()
        base_fee = (1).to_bytes(32, "big").hex()
        coinbase = "42" + "00" * 18 + "11"
        lines.append(f"block {i} {base_ts + i * 2} 30000000 {base_fee} {coinbase} {prevrandao} {parent_hash} {beacon}")
        for _ in range(logs_per_block):
            lines.append(f"tx {deposit_tx(tx_seq, ADDR_A, log_size)}")
            tx_seq += 1
        if both_contracts:
            lines.append(f"tx {deposit_tx(tx_seq, ADDR_B, log_size)}")
            tx_seq += 1
    with open(path, "w") as out:
        out.write("\n".join(lines) + "\n")


def node_binary():
    given = os.environ.get("SW_NODE_BIN", "")
    if given and os.path.isfile(given):
        return given
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(os.path.dirname(here))
    work = os.environ.get("SW_NODE_DIR", "/tmp/sw-node")
    candidate = os.path.join(work, "build", "target", "release", "node_driver")
    if os.path.isfile(candidate):
        return candidate
    sys.path.insert(0, here)
    import run
    return run.build(work)


def http_rpc(port, body_obj, origin=None):
    raw = json.dumps(body_obj).encode()
    headers = {"Content-Type": "application/json"}
    if origin is not None:
        headers["Origin"] = origin
    req = urllib.request.Request(f"http://127.0.0.1:{port}/", data=raw, headers=headers)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, json.loads(resp.read())


def http_get_text(port, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


class WsClient:
    def __init__(self, host, port, rcvbuf=None):
        self.host = host
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if rcvbuf is not None:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        self.sock.settimeout(10.0)
        self.sock.connect((host, port))
        self.buf = bytearray()
        self.notifications = []

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _read_more(self, timeout=5.0):
        self.sock.settimeout(timeout)
        chunk = self.sock.recv(65536)
        if not chunk:
            raise EOFError("socket closed")
        self.buf.extend(chunk)

    def upgrade(self, path="/", origin=None, version="13", key=None, extra=()):
        if key is None:
            key = base64.b64encode(os.urandom(16)).decode("ascii")
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {self.host}:{self.port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            f"Sec-WebSocket-Version: {version}",
        ]
        if origin is not None:
            lines.append(f"Origin: {origin}")
        for name, value in extra:
            lines.append(f"{name}: {value}")
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
        self.sock.sendall(raw)
        while b"\r\n\r\n" not in self.buf:
            self._read_more()
        sep = self.buf.index(b"\r\n\r\n")
        head = bytes(self.buf[:sep]).decode("latin1")
        del self.buf[:sep + 4]
        head_lines = head.split("\r\n")
        status = int(head_lines[0].split(" ", 2)[1])
        headers = {}
        for line in head_lines[1:]:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
        if status == 101:
            expected = base64.b64encode(hashlib.sha1(key.encode("ascii") + WS_GUID).digest()).decode("ascii")
            if headers.get("sec-websocket-accept") != expected:
                raise AssertionError(f"bad accept key: {headers.get('sec-websocket-accept')} != {expected}")
        return status, headers

    def send_frame(self, opcode, payload=b"", fin=True, mask=True):
        b0 = (0x80 if fin else 0) | (opcode & 0x0F)
        n = len(payload)
        m = 0x80 if mask else 0
        if n < 126:
            head = bytes([b0, m | n])
        elif n <= 65535:
            head = struct.pack("!BBH", b0, m | 126, n)
        else:
            head = struct.pack("!BBQ", b0, m | 127, n)
        if not mask:
            self.sock.sendall(head + payload)
            return
        key = os.urandom(4)
        masked = bytes(payload[i] ^ key[i & 3] for i in range(n))
        self.sock.sendall(head + key + masked)

    def recv_frame(self, timeout=5.0):
        while len(self.buf) < 2:
            self._read_more(timeout)
        b0, b1 = self.buf[0], self.buf[1]
        fin = (b0 & 0x80) != 0
        opcode = b0 & 0x0F
        masked = (b1 & 0x80) != 0
        if masked:
            raise AssertionError("server frame must not be masked")
        length = b1 & 0x7F
        pos = 2
        if length == 126:
            while len(self.buf) < 4:
                self._read_more(timeout)
            length = struct.unpack("!H", self.buf[2:4])[0]
            pos = 4
        elif length == 127:
            while len(self.buf) < 10:
                self._read_more(timeout)
            length = struct.unpack("!Q", self.buf[2:10])[0]
            pos = 10
        while len(self.buf) < pos + length:
            self._read_more(timeout)
        payload = bytes(self.buf[pos:pos + length])
        del self.buf[:pos + length]
        return fin, opcode, payload

    def rpc(self, method, params=(), req_id=1, binary=False, fragmented=False, interleave_ping=False):
        body = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": list(params)}).encode("utf-8")
        opcode = 2 if binary else 1
        if fragmented:
            mid = len(body) // 2
            self.send_frame(opcode, body[:mid], fin=False)
            if interleave_ping:
                self.send_frame(9, b"mid-ping", fin=True)
            self.send_frame(0, body[mid:], fin=True)
        else:
            self.send_frame(opcode, body, fin=True)
        got_pong = False
        while True:
            fin, op, payload = self.recv_frame()
            assert fin
            if op == 10:
                if payload == b"mid-ping":
                    got_pong = True
                continue
            if op == 9:
                self.send_frame(10, payload)
                continue
            assert op == 1, f"expected text frame, got {op}"
            msg = json.loads(payload.decode("utf-8"))
            if isinstance(msg, dict) and msg.get("method") == "eth_subscription":
                self.notifications.append(msg)
                continue
            if interleave_ping:
                assert got_pong, "did not receive interleaved pong"
            return msg

    def next_notification(self, timeout=5.0):
        if self.notifications:
            return self.notifications.pop(0)
        while True:
            fin, op, payload = self.recv_frame(timeout=timeout)
            assert fin
            if op == 9:
                self.send_frame(10, payload)
                continue
            assert op == 1
            msg = json.loads(payload.decode("utf-8"))
            assert msg.get("method") == "eth_subscription"
            return msg


class NodeProcess:
    def __init__(self, binary, chain_file, datadir, extra=()):
        os.makedirs(datadir, exist_ok=True)
        self.log_path = os.path.join(datadir, "node.log")
        self.log = open(self.log_path, "w+")
        cmd = [
            binary,
            "--replay-chain", chain_file,
            "--datadir", datadir,
            "--parallel", "0",
            "--jit", "0",
            "--rpc-listen", "127.0.0.1:0",
            "--rpc-workers", "2",
            "--metrics-listen", "127.0.0.1:0",
        ] + list(extra)
        self.proc = subprocess.Popen(cmd, stdout=self.log, stderr=subprocess.STDOUT)
        self.rpc_port = None
        self.metrics_port = None
        deadline = time.time() + 15.0
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self.log.seek(0)
                raise RuntimeError(f"node exited early rc={self.proc.returncode}:\n{self.log.read()}")
            self.log.seek(0)
            text = self.log.read()
            m_rpc = re.search(r"^I\trpc\tport\t(\d+)$", text, re.M)
            m_met = re.search(r"^I\tmetrics\tlistening\t[0-9.]+:(\d+)$", text, re.M)
            if m_rpc and m_met:
                self.rpc_port = int(m_rpc.group(1))
                self.metrics_port = int(m_met.group(1))
                break
            time.sleep(0.05)
        if self.rpc_port is None:
            self.stop()
            raise RuntimeError("timed out waiting for node rpc/metrics ports")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.log.close()


class WebSocketEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = node_binary()

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sw-ws-test-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_upgrade_cors_http_and_framing(self):
        chain = os.path.join(self.tmp, "chain.txt")
        write_replay_chain(chain, block_count=2)
        node = NodeProcess(
            self.binary, chain, os.path.join(self.tmp, "d1"),
            extra=["--replay-wait-ms", "4000", "--replay-linger-ms", "2000", "--rpc-max-body-mb", "1"],
        )
        try:
            status, body = http_rpc(node.rpc_port, {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []})
            self.assertEqual(status, 200)
            self.assertEqual(body["result"], "0x2105")

            _, sub_http = http_rpc(node.rpc_port, {"jsonrpc": "2.0", "id": 2, "method": "eth_subscribe", "params": ["newHeads"]})
            self.assertEqual(sub_http["error"]["code"], -32000)

            foreign = WsClient("127.0.0.1", node.rpc_port)
            st, _ = foreign.upgrade(path="/ws", origin="https://evil.example")
            self.assertEqual(st, 403)
            foreign.close()

            same = WsClient("127.0.0.1", node.rpc_port)
            st, _ = same.upgrade(path="/any/path?foo=bar", origin=f"http://127.0.0.1:{node.rpc_port}")
            self.assertEqual(st, 101)
            ans = same.rpc("eth_chainId", [], req_id=10, binary=True)
            self.assertEqual(ans["result"], "0x2105")
            ans2 = same.rpc("eth_chainId", [], req_id=11, fragmented=True, interleave_ping=True)
            self.assertEqual(ans2["result"], "0x2105")

            batch = json.dumps([
                {"jsonrpc": "2.0", "id": 20, "method": "eth_chainId", "params": []},
                {"jsonrpc": "2.0", "id": 21, "method": "net_version", "params": []},
            ]).encode("utf-8")
            same.send_frame(1, batch)
            _, op, payload = same.recv_frame()
            self.assertEqual(op, 1)
            results = json.loads(payload.decode("utf-8"))
            self.assertEqual(len(results), 2)
            self.assertEqual(results[0]["result"], "0x2105")
            self.assertEqual(results[1]["result"], "8453")

            same.send_frame(8, struct.pack("!H", 1000))
            _, op, payload = same.recv_frame()
            self.assertEqual(op, 8)
            self.assertEqual(struct.unpack("!H", payload[:2])[0], 1000)
            same.close()

            bad_mask = WsClient("127.0.0.1", node.rpc_port)
            self.assertEqual(bad_mask.upgrade()[0], 101)
            bad_mask.send_frame(1, b"{}", mask=False)
            _, op, payload = bad_mask.recv_frame()
            self.assertEqual(op, 8)
            self.assertEqual(struct.unpack("!H", payload[:2])[0], 1002)
            bad_mask.close()

            bad_utf8 = WsClient("127.0.0.1", node.rpc_port)
            self.assertEqual(bad_utf8.upgrade()[0], 101)
            bad_utf8.send_frame(1, b"\xff\xfe", mask=True)
            _, op, payload = bad_utf8.recv_frame()
            self.assertEqual(op, 8)
            self.assertEqual(struct.unpack("!H", payload[:2])[0], 1007)
            bad_utf8.close()

            oversized = WsClient("127.0.0.1", node.rpc_port)
            self.assertEqual(oversized.upgrade()[0], 101)
            oversized.sock.sendall(struct.pack("!BBQ", 0x81, 0xFF, 2 * 1024 * 1024) + b"\x01\x02\x03\x04")
            _, op, payload = oversized.recv_frame()
            self.assertEqual(op, 8)
            self.assertEqual(struct.unpack("!H", payload[:2])[0], 1009)
            oversized.close()
        finally:
            node.stop()

        node_cors = NodeProcess(
            self.binary, chain, os.path.join(self.tmp, "d2"),
            extra=["--replay-wait-ms", "4000", "--rpc-cors", "https://app.example"],
        )
        try:
            ok_c = WsClient("127.0.0.1", node_cors.rpc_port)
            self.assertEqual(ok_c.upgrade(origin="https://app.example")[0], 101)
            ok_c.close()
            no_c = WsClient("127.0.0.1", node_cors.rpc_port)
            self.assertEqual(no_c.upgrade(origin="https://other.example")[0], 403)
            no_c.close()
        finally:
            node_cors.stop()

    def test_subscribe_pushes_reorg_and_filters(self):
        chain = os.path.join(self.tmp, "chain.txt")
        write_replay_chain(chain, block_count=12, log_size=32, logs_per_block=1, both_contracts=True)
        node = NodeProcess(
            self.binary, chain, os.path.join(self.tmp, "d_reorg"),
            extra=[
                "--replay-wait-ms", "1500",
                "--replay-pace-ms", "40",
                "--replay-rewind-every", "7",
                "--replay-rewind-depth", "3",
                "--replay-linger-ms", "4000",
            ],
        )
        try:
            ws_heads = WsClient("127.0.0.1", node.rpc_port)
            ws_logs_a = WsClient("127.0.0.1", node.rpc_port)
            ws_logs_b = WsClient("127.0.0.1", node.rpc_port)
            self.addCleanup(ws_heads.close)
            self.addCleanup(ws_logs_a.close)
            self.addCleanup(ws_logs_b.close)
            self.assertEqual(ws_heads.upgrade("/heads")[0], 101)
            sub_heads = ws_heads.rpc("eth_subscribe", ["newHeads"], req_id=1)["result"]
            self.assertTrue(sub_heads.startswith("0x"))

            self.assertEqual(ws_logs_a.upgrade("/logs-a")[0], 101)
            sub_logs_a = ws_logs_a.rpc("eth_subscribe", ["logs", {"address": "0x" + ADDR_A, "topics": ["0x" + TOPIC_A]}], req_id=2)["result"]

            self.assertEqual(ws_logs_b.upgrade("/logs-b")[0], 101)
            sub_logs_b = ws_logs_b.rpc("eth_subscribe", ["logs", {"address": "0x" + ADDR_B}], req_id=3)["result"]

            _, bf_res = http_rpc(node.rpc_port, {"jsonrpc": "2.0", "id": 4, "method": "eth_newBlockFilter", "params": []})
            blk_filter = bf_res["result"]
            _, lf_res = http_rpc(
                node.rpc_port,
                {"jsonrpc": "2.0", "id": 5, "method": "eth_newFilter", "params": [{"fromBlock": "0x1", "toBlock": "latest", "address": "0x" + ADDR_A}]},
            )
            log_filter = lf_res["result"]

            expected_head_seq = [1, 2, 3, 4, 5, 6, 7, 5, 6, 7, 8, 9, 10, 11, 12]
            seen_heads = []
            while len(seen_heads) < len(expected_head_seq):
                note = ws_heads.next_notification(timeout=10.0)
                self.assertEqual(note["params"]["subscription"], sub_heads)
                header = note["params"]["result"]
                self.assertIn("parentHash", header)
                self.assertIn("stateRoot", header)
                self.assertNotIn("transactions", header)
                seen_heads.append(int(header["number"], 16))
            self.assertEqual(seen_heads, expected_head_seq)

            expected_a_events = [
                (1, False), (2, False), (3, False), (4, False), (5, False), (6, False), (7, False),
                (7, True), (6, True), (5, True),
                (5, False), (6, False), (7, False), (8, False), (9, False), (10, False), (11, False), (12, False),
            ]
            seen_a = []
            while len(seen_a) < len(expected_a_events):
                note = ws_logs_a.next_notification(timeout=10.0)
                self.assertEqual(note["params"]["subscription"], sub_logs_a)
                log = note["params"]["result"]
                self.assertEqual(log["address"], "0x" + ADDR_A)
                self.assertEqual(log["topics"][0], "0x" + TOPIC_A)
                seen_a.append((int(log["blockNumber"], 16), log["removed"]))
            self.assertEqual(seen_a, expected_a_events)

            seen_b = []
            while len(seen_b) < len(expected_a_events):
                note = ws_logs_b.next_notification(timeout=10.0)
                self.assertEqual(note["params"]["subscription"], sub_logs_b)
                log = note["params"]["result"]
                self.assertEqual(log["address"], "0x" + ADDR_B)
                seen_b.append((int(log["blockNumber"], 16), log["removed"]))
            self.assertEqual(seen_b, expected_a_events)

            self.assertTrue(ws_heads.rpc("eth_unsubscribe", [sub_heads], req_id=9)["result"])
            self.assertFalse(ws_heads.rpc("eth_unsubscribe", [sub_heads], req_id=10)["result"])

            _, blk_changes = http_rpc(node.rpc_port, {"jsonrpc": "2.0", "id": 11, "method": "eth_getFilterChanges", "params": [blk_filter]})
            self.assertEqual(len(blk_changes["result"]), len(expected_head_seq))
            _, blk_changes_empty = http_rpc(node.rpc_port, {"jsonrpc": "2.0", "id": 12, "method": "eth_getFilterChanges", "params": [blk_filter]})
            self.assertEqual(blk_changes_empty["result"], [])

            _, log_changes = http_rpc(node.rpc_port, {"jsonrpc": "2.0", "id": 13, "method": "eth_getFilterChanges", "params": [log_filter]})
            got_filter_events = [(int(l["blockNumber"], 16), l["removed"]) for l in log_changes["result"]]
            self.assertEqual(got_filter_events, expected_a_events)

            _, hist_logs = http_rpc(node.rpc_port, {"jsonrpc": "2.0", "id": 14, "method": "eth_getFilterLogs", "params": [log_filter]})
            self.assertEqual([int(l["blockNumber"], 16) for l in hist_logs["result"]], list(range(1, 13)))

            _, uninstalled = http_rpc(node.rpc_port, {"jsonrpc": "2.0", "id": 15, "method": "eth_uninstallFilter", "params": [log_filter]})
            self.assertTrue(uninstalled["result"])
            _, missing = http_rpc(node.rpc_port, {"jsonrpc": "2.0", "id": 16, "method": "eth_getFilterChanges", "params": [log_filter]})
            self.assertEqual(missing["error"]["code"], -32000)

            ws_heads.close()
            ws_logs_a.close()
            ws_logs_b.close()
        finally:
            node.stop()

    def test_slow_reader_and_flood(self):
        chain = os.path.join(self.tmp, "chain_big.txt")
        write_replay_chain(chain, block_count=80, log_size=32768, logs_per_block=2, both_contracts=False)
        node = NodeProcess(
            self.binary, chain, os.path.join(self.tmp, "d_slow"),
            extra=[
                "--replay-wait-ms", "1500",
                "--replay-pace-ms", "15",
                "--replay-linger-ms", "4000",
                "--rpc-idle-timeout", "30",
            ],
        )
        try:
            slow = WsClient("127.0.0.1", node.rpc_port, rcvbuf=4096)
            self.assertEqual(slow.upgrade("/slow")[0], 101)
            slow.rpc("eth_subscribe", ["logs", {}], req_id=1)

            fast = WsClient("127.0.0.1", node.rpc_port)
            self.assertEqual(fast.upgrade("/fast")[0], 101)
            sub_fast_heads = fast.rpc("eth_subscribe", ["newHeads"], req_id=2)["result"]

            stop_flood = threading.Event()
            flood_errors = []

            def flood_worker():
                try:
                    c = WsClient("127.0.0.1", node.rpc_port)
                    c.upgrade("/flood")
                    seq = 1
                    while not stop_flood.is_set() and seq <= 40:
                        batch = json.dumps([
                            {"jsonrpc": "2.0", "id": seq * 10 + j, "method": "eth_blockNumber", "params": []}
                            for j in range(10)
                        ]).encode("utf-8")
                        c.send_frame(1, batch)
                        _, op, payload = c.recv_frame(timeout=5.0)
                        assert op == 1
                        arr = json.loads(payload.decode("utf-8"))
                        assert len(arr) == 10
                        seq += 1
                    c.close()
                except Exception as exc:
                    flood_errors.append(exc)

            flooders = [threading.Thread(target=flood_worker) for _ in range(4)]
            for t in flooders:
                t.start()

            received_heads = []
            while len(received_heads) < 80:
                note = fast.next_notification(timeout=15.0)
                self.assertEqual(note["params"]["subscription"], sub_fast_heads)
                received_heads.append(int(note["params"]["result"]["number"], 16))
            self.assertEqual(received_heads, list(range(1, 81)))

            stop_flood.set()
            for t in flooders:
                t.join(timeout=10.0)
            self.assertEqual(flood_errors, [])

            deadline = time.time() + 5.0
            drops = 0
            while time.time() < deadline:
                _, text = http_get_text(node.metrics_port, "/metrics")
                m = re.search(r"^sidewinder_rpc_ws_slow_drops_total\s+(\d+)$", text, re.M)
                if m and int(m.group(1)) >= 1:
                    drops = int(m.group(1))
                    break
                time.sleep(0.05)
            self.assertGreaterEqual(drops, 1)

            slow.sock.settimeout(2.0)
            closed_seen = False
            try:
                while True:
                    chunk = slow.sock.recv(65536)
                    if not chunk:
                        closed_seen = True
                        break
            except (ConnectionResetError, BrokenPipeError, OSError):
                closed_seen = True
            self.assertTrue(closed_seen)

            _, check = http_rpc(node.rpc_port, {"jsonrpc": "2.0", "id": 99, "method": "eth_blockNumber", "params": []})
            self.assertEqual(int(check["result"], 16), 80)

            slow.close()
            fast.close()
        finally:
            node.stop()


if __name__ == "__main__":
    unittest.main()
