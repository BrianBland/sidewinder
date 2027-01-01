"""The node as a user starts it: ./sidewinder with the options of the README, on a small chain of its own."""
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

here = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [here, os.path.dirname(here)]
from engine_test import free_port, write_genesis
from ethereum import token

SIDEWINDER = os.path.join(os.path.dirname(os.path.dirname(here)), "sidewinder")
SMALL = ("--memory-gb", "8", "--jobs", "2")


def ask(port, method, secret=None):
    headers = {"Content-Type": "application/json"} | ({"Authorization": "Bearer " + token(secret)} if secret else {})
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": []}).encode()
    with urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:%d/" % port, body, headers), timeout=10) as reply:
        return json.load(reply)["result"]


class Program(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kept = tempfile.TemporaryDirectory(prefix="sw-program-", dir=os.environ.get("SW_TEST_ROOM", "/var/tmp"))
        cls.program = subprocess.run([SIDEWINDER, "build"], stdout=subprocess.PIPE, text=True, check=True).stdout.strip()
        cls.genesis = os.path.join(cls.kept.name, "genesis.json")
        write_genesis(cls.genesis)

    @classmethod
    def tearDownClass(cls):
        cls.kept.cleanup()

    def home(self):
        return os.path.join(self.kept.name, self.id().rsplit(".", 1)[1])

    def said(self, *words, code):
        done = subprocess.run([self.program, *words], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)
        self.assertEqual(done.returncode, code, done.stdout)
        return done.stdout

    def start(self, *words, env=None):
        log = open(os.path.join(self.kept.name, self.id() + ".log"), "a+")
        self.addCleanup(log.close)
        node = subprocess.Popen([SIDEWINDER, "run", "--genesis", self.genesis, "--datadir", self.home(), *SMALL, *words], stdout=log, stderr=subprocess.STDOUT, env=dict(os.environ, **(env or {})))
        self.addCleanup(node.wait)
        self.addCleanup(node.kill)
        return node, log.name

    def told(self, node, path, pattern):
        for _ in range(600):
            with open(path) as log:
                text = log.read()
            if re.search(pattern, text):
                return text
            self.assertIsNone(node.poll(), text)
            time.sleep(0.05)
        self.fail("%r is not in\n%s" % (pattern, text))

    def test_a_chain_of_ones_own_answers_and_stops(self):
        rpc, engine, numbers = free_port(), free_port(), free_port()
        node, log = self.start("--rpc-listen", str(rpc), "--engine-listen", str(engine), "--metrics", str(numbers))
        text = self.told(node, log, "engine listening")
        self.assertNotIn("\t", text)
        secret = os.path.join(self.home(), "jwt.hex")
        self.assertEqual(stat.S_IMODE(os.stat(secret).st_mode), 0o600)
        with open(secret) as kept:
            self.assertEqual(ask(engine, "eth_chainId", bytes.fromhex(kept.read())), hex(13371337))
        self.assertEqual(ask(rpc, "eth_blockNumber"), "0x0")
        with urllib.request.urlopen("http://127.0.0.1:%d/metrics" % numbers, timeout=10) as page:
            self.assertIn(b"sidewinder_", page.read())
        self.assertIn("another node is using", self.said("run", "--genesis", self.genesis, "--datadir", self.home(), *SMALL, code=1))
        node.send_signal(signal.SIGTERM)
        self.assertEqual(node.wait(60), 0)
        node, log = self.start("--engine-listen", str(engine), env={"SW_LOG_LINES": "1"})
        self.told(node, log, "I\tengine\tlistening\t")
        node.send_signal(signal.SIGINT)
        self.assertEqual(node.wait(60), 0)

    def test_a_directory_keeps_the_chain_it_began_with(self):
        node, log = self.start("--engine-listen", str(free_port()))
        self.told(node, log, "engine listening")
        node.send_signal(signal.SIGTERM)
        self.assertEqual(node.wait(60), 0)
        kept = {name: os.path.getsize(os.path.join(self.home(), name)) for name in os.listdir(self.home())}
        for other in ((), ("--network", "hoodi", "--checkpoint", "0x" + "11" * 32)):
            self.assertIn("belongs to chain 13371337", self.said("run", "--datadir", self.home(), *SMALL, *other, code=1))
        os.remove(os.path.join(self.home(), "hashes"))
        self.assertIn("belongs to chain 13371337", self.said("run", "--datadir", self.home(), "--memory-gb", "8", code=1))
        del kept["hashes"]
        self.assertEqual(kept, {name: os.path.getsize(os.path.join(self.home(), name)) for name in os.listdir(self.home())})

    def test_check_says_what_the_node_needs(self):
        good = self.said("check", "--genesis", self.genesis, "--datadir", self.home(), *SMALL, code=0)
        self.assertNotIn("FAIL", good)
        for name in ("kernel", "io_uring", "open files", "clock", "disk", "memory"):
            self.assertRegex(good, r"(?m)^(ok|warn) +%s " % name)
        self.assertFalse(os.path.exists(self.home()))
        self.assertRegex(self.said("check", "--datadir", self.home(), "--memory-gb", "1", code=1), r"(?m)^FAIL +memory ")

    def test_words_it_does_not_know_are_refused(self):
        self.assertIn("usage:", self.said("--help", code=0))
        for words, answer in (
            (("start",), "there is no command start"),
            (("run",), "--datadir"),
            (("run", "--datadir", self.home(), "--pool-mb", "64"), "--pool-mb"),
            (("run", "--datadir", self.home(), "--network", "base"), "--network"),
            (("run", "--datadir", self.home(), "--p2p-port", "1"), "--p2p-port"),
            (("run", "--datadir", self.home(), "--jobs", "many"), "--jobs takes a number in range, not many"),
            (("run", "--datadir", self.home(), "--jobs"), "--jobs needs a value"),
            (("run", "--datadir", self.home(), "--until", "5", "--engine-listen", "1"), "--until is for a node that fetches blocks itself"),
            (("run", "--datadir", self.home(), "--coil", "a"), "a snapshot needs"),
        ):
            self.assertIn(answer, self.said(*words, code=1))
        self.assertFalse(os.path.exists(self.home()))


if __name__ == "__main__":
    unittest.main()
