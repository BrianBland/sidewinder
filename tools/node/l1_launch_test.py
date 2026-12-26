import io
import os
import re
import shutil
import signal
import socket
import sys
import tempfile
import threading
import time
import unittest

here = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, here)
import l1_launch
import launch
import run
import status

FAKE = """
import os, signal, sys, time
name, mode, place = sys.argv[1:4]
def note(text):
    with open(place, "a") as out:
        out.write("%s %s\\n" % (name, text))
def stop(number, frame):
    note("asked")
    time.sleep(0.3)
    note("ended")
    print("F\\thead\\t9\\t0xab")
    sys.stdout.flush()
    os._exit(0)
signal.signal(signal.SIGTERM, signal.SIG_IGN if mode == "deaf" else stop)
note("began")
print("I\\tready\\t5\\t0xab" if name == "ethereum" else "I\\tcoil\\thead\\t5\\troots_block\\t5")
sys.stdout.flush()
starts = open(place).read().count(name + " began")
if mode == "once" and starts == 1 or mode == "always":
    time.sleep(0.1)
    sys.stderr.write("panicked: a planted end\\n")
    sys.stderr.flush()
    os._exit(1)
time.sleep(60)
"""


class Pairs(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="sw-pair-")
        self.script = os.path.join(self.directory, "node.py")
        self.notes = os.path.join(self.directory, "notes")
        launch.write(self.script, FAKE)
        launch.write(self.notes, "")
        self.kept = (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM), l1_launch.LONGEST_REST)
        l1_launch.LONGEST_REST = 0

    def tearDown(self):
        signal.signal(signal.SIGINT, self.kept[0])
        signal.signal(signal.SIGTERM, self.kept[1])
        l1_launch.LONGEST_REST = self.kept[2]
        shutil.rmtree(self.directory)

    def told(self):
        return launch.read(self.notes).split("\n")[:-1]

    def play(self, base, ethereum, until, signals=1):
        out, lock = io.StringIO(), threading.Lock()
        children = []
        for name, mode, view in (("base", base, lambda: status.Readable(0.0)), ("ethereum", ethereum, lambda: status.ReadableEthereum(0.0))):
            log = launch.Log(os.path.join(self.directory, name + ".log"))
            self.addCleanup(log.close)
            words = [sys.executable, "-I", self.script, name, mode, self.notes]
            children.append(l1_launch.Child(name, words, log, view, l1_launch.Prefixed(out, lock, name)))

        def interrupt():
            deadline = time.time() + 20
            while not until(self.told(), out.getvalue()) and time.time() < deadline:
                time.sleep(0.02)
            for _ in range(signals):
                os.kill(os.getpid(), signal.SIGINT)
                time.sleep(0.5)

        threading.Thread(target=interrupt, daemon=True).start()
        code = l1_launch.supervise(*children)
        return code, self.told(), out.getvalue()

    def test_one_signal_stops_base_first_and_its_l1_last(self):
        code, told, shown = self.play("calm", "calm", lambda told, _: len(told) == 2)
        self.assertEqual(code, 0)
        self.assertEqual(sorted(told[:2]), ["base began", "ethereum began"])
        self.assertEqual(told[2:], ["base asked", "base ended", "ethereum asked", "ethereum ended"])
        self.assertIn("base      stopped cleanly", shown)
        self.assertIn("ethereum  stopped cleanly", shown)

    def test_a_node_that_dies_comes_back_and_the_other_does_not_notice(self):
        for modes, name in ((("calm", "once"), "ethereum"), (("once", "calm"), "base")):
            launch.write(self.notes, "")
            code, told, shown = self.play(*modes, lambda told, _: told.count(name + " began") == 2)
            self.assertEqual(code, 0)
            self.assertEqual((told.count("base began"), told.count("ethereum began")), (1, 2) if name == "ethereum" else (2, 1))
            self.assertIn("a planted end", shown)
            self.assertRegex(shown, name + r" +starting it again in")

    def test_a_node_that_always_dies_is_given_up_and_the_other_goes_on(self):
        code, told, shown = self.play("calm", "always", lambda _, shown: "not started again" in shown)
        self.assertEqual(code, 1)
        self.assertEqual(told.count("ethereum began"), l1_launch.MOST_QUICK_ENDS)
        self.assertEqual(told[-2:], ["base asked", "base ended"])

    def test_a_second_signal_kills_both(self):
        began = time.time()
        code, told, _ = self.play("deaf", "deaf", lambda told, _: len(told) == 2, signals=2)
        self.assertEqual(code, 1)
        self.assertLess(time.time() - began, 30)


class Planned(unittest.TestCase):
    def test_the_memory_of_both_is_the_memory_of_the_machine(self):
        for gigabytes in (8, 16, 64, 128, 512):
            memory = gigabytes << 30
            base, l1 = l1_launch.shares(memory)
            self.assertEqual(base + l1, memory)
            self.assertGreaterEqual(base, l1)
            self.assertLessEqual(l1, 48 << 30)
            self.assertGreater(l1, memory // 16)

    def test_a_state_that_is_there_counts_with_its_own_size(self):
        with tempfile.TemporaryDirectory() as home:
            self.assertEqual(l1_launch.trie_mb("sepolia", home), l1_launch.TRIE_MB["sepolia"])
            with open(os.path.join(home, "roots.frontier"), "w") as file:
                file.truncate(700 << 20)
            self.assertEqual(l1_launch.trie_mb("sepolia", home), l1_launch.TRIE_MB["sepolia"])
            launch.write(os.path.join(home, "anchor"), "")
            self.assertEqual(l1_launch.trie_mb("sepolia", home), 701)
            with open(os.path.join(home, "head.fpages1"), "w") as file:
                file.truncate(3000 << 20)
            sizes = l1_launch.machine("sepolia", home, "", lambda memory: 12 << 30)["sizes"]
            self.assertEqual((sizes["trie_mb"], sizes["arena_gb"]), (3001, 3))
            self.assertEqual(l1_launch.machine("sepolia", home, "genesis.json")["sizes"]["trie_mb"], launch.LEAST_TRIE_MB)

    def test_a_taken_port_is_passed_over(self):
        with socket.socket() as other:
            other.bind(("127.0.0.1", 0))
            other.listen()
            taken = set()
            kept = l1_launch.PORTS["rpc"]
            l1_launch.PORTS["rpc"] = other.getsockname()[1]
            try:
                first = l1_launch.free_port("rpc", "127.0.0.1", taken)
                second = l1_launch.free_port("rpc", "127.0.0.1", taken)
            finally:
                l1_launch.PORTS["rpc"] = kept
            self.assertEqual(len({other.getsockname()[1], first, second}), 3)

    def test_base_gets_the_addresses_that_its_l1_listens_on(self):
        machine = {"memory": 32 << 30, "cores": 16, "sizes": launch.sizing(16, 32 << 30, True)}
        words, asked = l1_launch.l1_command("node", "sepolia", "/tmp/x", ["--checkpoint", "0x" + "ab" * 32, "--peers", "7"], machine)
        said = dict(zip(words[2::2], words[3::2]))
        self.assertEqual(said["--network"], "sepolia")
        self.assertEqual(said["--peers"], "7")
        self.assertEqual(said["--checkpoint"], "0x" + "ab" * 32)
        self.assertEqual(l1_launch.l1_words(asked), ["--l1", "http://" + said["--rpc-listen"], "--l1-beacon", "http://" + said["--beacon-listen"]])
        ports = [said[flag].rpartition(":")[2] for flag in ("--rpc-listen", "--beacon-listen", "--p2p-port", "--beacon-port")]
        self.assertEqual(len(set(ports)), 4)
        self.assertEqual(int(said["--memory-mb"]), 32 << 10)

    def test_every_flag_given_to_the_node_is_one_that_it_reads(self):
        source = launch.read(os.path.join(here, "ethereum.rs"))
        known = set(re.findall(r'"(--[a-z0-9-]+)" =>', source)) | set(re.findall(r'name == "(--[a-z0-9-]+)"', source))
        machine = {"memory": 32 << 30, "cores": 16, "sizes": launch.sizing(16, 32 << 30, True)}
        asked = l1_launch.parser().parse_args(["--checkpoint", "0x00", "--rpc-listen", "1", "--rpc-cors", "*", "--engine-listen", "2", "--engine-jwt", "f", "--beacon-listen", "3", "--metrics", "4", "--blob-gb", "5", "--all-blobs"])
        words = l1_launch.command("node", "hoodi", "/tmp/x", "/tmp/g", asked, [], machine)
        self.assertEqual([word for word in words if word.startswith("--") and word not in known], [])

    def test_the_directory_of_one_node_is_not_taken_for_two(self):
        with tempfile.TemporaryDirectory() as top:
            self.assertEqual(l1_launch.homes(top, "base-sepolia"), (os.path.join(top, "base-sepolia"), os.path.join(top, "sepolia")))
            launch.write(os.path.join(top, "network"), "base-mainnet\n")
            with self.assertRaises(SystemExit) as refusal:
                l1_launch.homes(top, "base-mainnet")
            self.assertIn("directory of one node", str(refusal.exception))


class Lines(unittest.TestCase):
    def test_the_line_of_an_ethereum_node(self):
        seen = status.EthereumStatus()
        self.assertIn("starting", seen.line(0))
        seen.take("Y\tstate=42%\tleft=9m\tpeers=31\n")
        self.assertIn("snap sync: state 42% left 9m peers 31", seen.line(0))
        seen.take("I\tready\t1200\t0xab\n")
        self.assertEqual(seen.events, ["state on disk is at block 1,200"])
        seen.take("T\thead=1234\ttime=%d\tsafe=1200\tfinalized=1200\tpeers=9\tbeacon_peers=30\twaiting=0\tsyncing=0\n" % (time.time() - 5))
        line = seen.line(4096)
        for part in ("block 1,234  at the tip", "peers 9+30", "finalized 1,200", "memory 4.0 GB"):
            self.assertIn(part, line)
        for told in ("I\tready\tms=31", "H\t11880949\t0xab\tblock\tsafe=0xcd", "I\tanchor\tslot=11880864\troot=0xab\tvouched"):
            seen.take("B\t" + told + "\n")
        self.assertIn("slot 11,880,949", seen.line(0))
        self.assertEqual((seen.head, seen.events[-1]), (1234, "beacon chain: starts at slot 11880864"))
        seen.take("T\thead=1234\ttime=5\tsafe=-\tfinalized=-\tpeers=9\tbeacon_peers=0\twaiting=0\tsyncing=0\n")
        self.assertIn("looking for beacon peers", seen.line(0))
        told = len(seen.events)
        seen.take("E\t1235\t183\t21000000\t9.100\tok\tdecode\t0.100\treads\t1.000\texec\t5.000\troot\t2.000\tcommit\t1.000\n")
        self.assertEqual((len(seen.events), seen.last_error), (told, None))
        seen.take("E\t1236\t0\t0\t9.100\tREFUSED 0xab gas used\n")
        self.assertIn("REFUSED 0xab", seen.events[-1])


if __name__ == "__main__":
    unittest.main()
