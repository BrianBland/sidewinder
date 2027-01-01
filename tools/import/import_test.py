import gzip
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
FIXTURE = os.path.join(ROOT, "fixtures", "reth")
with open(os.path.join(FIXTURE, "state.json")) as source:
    STATE = json.load(source)
HASH, PARENT = "0x" + "11" * 32, "0x" + "22" * 32
SPLIT, WHOLE = "15000", str(1 << 20)


class Node(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["content-length"])))
        answers = {
            "eth_syncing": False,
            "eth_blockNumber": hex(STATE["block"]),
            "eth_getBlockByNumber": {"hash": HASH, "parentHash": PARENT, "stateRoot": STATE["root"], "timestamp": "0x1"},
            "debug_getRawHeader": "0xc0",
        }
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": answers[request["method"]]}).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def python(*arguments):
    return subprocess.run([sys.executable, "-I", *arguments], capture_output=True, text=True)


class ImportFromReth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        built = python(os.path.join(HERE, "run.py"), "--build-only")
        assert built.returncode == 0, built.stderr
        cls.driver = built.stdout.split()[-1]

    def setUp(self):
        room = tempfile.TemporaryDirectory()
        self.addCleanup(room.cleanup)
        self.room = room.name
        self.database = os.path.join(self.room, "mdbx.dat")
        with gzip.open(os.path.join(FIXTURE, "mdbx.dat.gz")) as packed, open(self.database, "wb") as out:
            out.write(packed.read())
        os.chmod(self.database, 0o444)

    def drive(self, name, block, root, large):
        command = [self.driver, self.database, os.path.join(self.room, name), str(block), HASH, PARENT, root, large, "4"]
        return subprocess.run(command, capture_output=True, text=True)

    def frontier(self, store, *arguments):
        out = os.path.join(self.room, "state", "state")
        done = python(os.path.join(ROOT, "tools", "rootd", "run.py"), "frontier", "--store", store, "--out", out, "--arena-gb", "2", "--threads", "4", *arguments)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("frontier root equals header state root: true", done.stdout)

    def test_the_command_and_the_frontier_reach_the_root_of_the_header(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Node)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        done = python(os.path.join(HERE, "run.py"), "--db", self.database, "--rpc", "http://127.0.0.1:%d" % server.server_port, "--out", self.room, "--threads", "4")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("RESULT ok", done.stdout)
        snapshot = os.path.join(self.room, "mainnet-%d" % STATE["block"])
        with open(snapshot + ".READY") as ready:
            self.assertEqual(ready.read().strip(), STATE["root"])
        self.frontier(os.path.join(snapshot, "coil"))

    def test_a_storage_split_over_the_threads_reads_back_whole(self):
        done = self.drive("split", STATE["block"], STATE["root"], SPLIT)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.frontier(os.path.join(self.room, "split"), "--expected", STATE["root"])

    def test_another_root_or_block_is_refused(self):
        for block, root, reason in ((STATE["block"], HASH, "the state root is"), (STATE["block"] + 1, STATE["root"], "stands at block")):
            done = self.drive("refused", block, root, WHOLE)
            self.assertEqual(done.returncode, 1, done.stdout)
            self.assertIn(reason, done.stdout)
            meta = os.path.join(self.room, "refused.meta")
            self.assertFalse(os.path.exists(meta) and os.path.getsize(meta))


if __name__ == "__main__":
    unittest.main()
