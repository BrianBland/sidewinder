import gzip
import hashlib
import io
import json
import os
import re
import shutil
import signal
import sys
import tempfile
import threading
import time
import unittest

here = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, here)
import launch
import run

CHAIN_IDS = {"base-mainnet": 8453, "base-sepolia": 84532}
FAKE_NODE = """
import signal, sys, time
mode = sys.argv[1]
def stop(number, frame):
    print("I\\tstopping\\tsignal=%d" % number)
    print("F\\thead\\t777\\t0xab")
    print("F\\thalted\\t-")
    sys.stdout.flush()
    sys.exit(0)
if mode != "deaf":
    signal.signal(signal.SIGTERM, stop)
else:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
print("I\\tcoil\\thead\\t500\\troots_block\\t500")
print("P\\tt_ms=5000\\tpeers=7\\tpeer_latest=9000\\tfetched=600\\tqueued=1\\tverified=100\\thead=600\\texec_s=1.0\\tmgas=50.0")
print("P\\tt_ms=10000\\tpeers=7\\tpeer_latest=9000\\tfetched=900\\tqueued=1\\tverified=350\\thead=850\\texec_s=2.0\\tmgas=150.0")
sys.stdout.flush()
if mode == "mismatch":
    print("E\\t851\\t3\\t0\\t1.000\\tMISMATCH gas=1/2")
    print("F\\thead\\t850\\t0xcd")
    print("F\\thalted\\t851 verification mismatch")
    sys.exit(1)
if mode == "crash":
    sys.stderr.write("thread 'main' panicked: coil overlay\\n")
    sys.stderr.flush()
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    import os
    os.kill(os.getpid(), signal.SIGILL)
print("READY")
sys.stdout.flush()
time.sleep(60)
"""


class Harness(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.script = os.path.join(self.directory, "node.py")
        launch.write(self.script, FAKE_NODE)
        self.kept = (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM))

    def tearDown(self):
        signal.signal(signal.SIGINT, self.kept[0])
        signal.signal(signal.SIGTERM, self.kept[1])
        shutil.rmtree(self.directory)

    def supervise(self, mode, signals=0, view=None):
        out = io.StringIO()
        log = launch.Log(os.path.join(self.directory, "log"))

        def interrupt():
            deadline = time.time() + 20
            while "READY" not in launch.read(log.path) and time.time() < deadline:
                log.flush()
                time.sleep(0.05)
            for _ in range(signals):
                os.kill(os.getpid(), signal.SIGINT)
                time.sleep(0.5)

        if signals:
            threading.Thread(target=interrupt, daemon=True).start()
        code = launch.supervise([sys.executable, "-I", self.script, mode], log, view or launch.Raw(), out)
        log.close()
        return code, out.getvalue(), launch.read(log.path)


class Supervised(Harness):
    def test_the_machine_lines_pass_through_and_reach_the_log(self):
        code, shown, logged = self.supervise("mismatch")
        self.assertEqual(code, 1)
        self.assertIn("P\tt_ms=10000\tpeers=7", shown)
        self.assertIn("F\thalted\t851 verification mismatch", shown)
        self.assertIn("P\tt_ms=10000", logged)
        self.assertTrue(logged.startswith("START\t"))
        self.assertIn("END\t", logged)

    def test_one_interrupt_asks_the_node_to_stop_and_waits_for_it(self):
        code, shown, logged = self.supervise("clean", signals=1)
        self.assertEqual(code, 0)
        self.assertIn("I\tstopping\tsignal=15", logged)
        self.assertIn("F\thead\t777", shown)

    def test_a_second_interrupt_kills_a_node_that_does_not_stop(self):
        began = time.time()
        code, shown, logged = self.supervise("deaf", signals=2)
        self.assertEqual(code, 1)
        self.assertLess(time.time() - began, 30)
        self.assertIn("code=-9", logged)

    def test_what_the_node_says_on_stderr_reaches_the_log(self):
        code, shown, logged = self.supervise("crash")
        self.assertEqual(code, 1)
        self.assertIn("panicked: coil overlay", logged)
        self.assertIn("code=-4", logged)


class Sizing(unittest.TestCase):
    def test_caches_never_take_more_than_half_of_memory(self):
        for megabytes in list(range(4096, 70000, 517)) + [96 << 10, 128 << 10, 512 << 10, 2 << 20]:
            for cores in (1, 2, 4, 8, 16, 32, 128):
                sizes = launch.sizing(cores, megabytes << 20)
                spent = sizes["pool_gb"] * 1024 + sizes["value_mb"] + sizes["sieve_mb"] + sizes["jit_mb"] + launch.CODE_CACHE_MB
                self.assertEqual(spent, sizes["cache_mb"])
                self.assertTrue(sizes["fits"], megabytes)
                self.assertLessEqual(spent, megabytes // 2, (megabytes, sizes))
                self.assertGreaterEqual(sizes["pool_gb"], 1)
                self.assertLessEqual(sizes["arena_gb"] * 1024, megabytes)
                self.assertTrue(2 <= sizes["parallel"] <= 8 and sizes["parallel"] <= max(2, cores))
                self.assertTrue(1 <= sizes["root_lanes"] <= 8)

    def test_a_large_machine_gets_the_sizes_the_authors_follow_with(self):
        sizes = launch.sizing(32, 125 << 30)
        self.assertEqual((sizes["pool_gb"], sizes["value_mb"], sizes["sieve_mb"], sizes["jit_mb"], sizes["parallel"], sizes["lookahead"]), (16, 2048, 4096, 512, 8, 32))

    def test_too_little_memory_is_reported_not_hidden(self):
        self.assertFalse(launch.sizing(4, 2 << 30)["fits"])

    def test_more_memory_never_shrinks_a_cache(self):
        previous = launch.sizing(8, 4 << 30)
        for gigabytes in range(5, 200):
            sizes = launch.sizing(8, gigabytes << 30)
            for name in ("pool_gb", "value_mb", "sieve_mb", "jit_mb", "arena_gb"):
                self.assertGreaterEqual(sizes[name], previous[name], (gigabytes, name))
            previous = sizes


class Flags(unittest.TestCase):
    def plan(self, argv):
        return launch.plan_run(argv, run)

    def driver_flags(self):
        text = launch.read(os.path.join(here, "driver.rs"))
        return set(re.findall(r'^\s+"(--[a-z0-9-]+)" =>', text, re.M))

    def test_what_the_user_passes_wins_over_the_defaults(self):
        own, args, home, snapshot = self.plan(["--datadir", "/tmp/x", "--parallel", "3", "--jit", "0", "--pool-gb", "2"])
        self.assertEqual((args.parallel, args.jit, args.pool_gb), (3, 0, 2))
        self.assertTrue(args.follow and args.graceful and args.quiet)
        self.assertFalse(snapshot)
        self.assertEqual(args.datadir, "/tmp/x")
        self.assertEqual(args.cl_book, "/tmp/x/clbook")

    def test_until_syncs_and_stops_instead_of_following(self):
        own, args, home, snapshot = self.plan(["--datadir", "/tmp/x", "--until", "1000"])
        self.assertFalse(args.follow)
        self.assertEqual(args.until, 1000)

    def test_defaults_follow_with_the_jit_at_64_and_run_for_ever(self):
        own, args, home, snapshot = self.plan(["--datadir", "/tmp/x"])
        self.assertEqual(args.jit, 64)
        self.assertGreater(args.parallel, 0)
        self.assertGreaterEqual(args.duration, 10 * 365 * 86400)
        self.assertLess(args.duration * 1000 * 1_000_000, 1 << 63)
        self.assertGreater(args.count, 1 << 32)

    def test_a_snapshot_keeps_its_three_paths_and_persists_beside_the_overlay(self):
        own, args, home, snapshot = self.plan(["--coil", "/s/coil", "--overlay", "/r/coil", "--roots", "/k/state", "--anchor", "72131931", "--l1", "http://a", "--l1-beacon", "http://b"])
        self.assertTrue(snapshot)
        self.assertEqual((args.coil, args.overlay, args.roots, args.persist, args.anchor), ("/s/coil", "/r/coil", "/k/state", "/r/rootd", 72131931))
        self.assertEqual((args.l1, args.l1_beacon), ("http://a", "http://b"))
        with self.assertRaises(SystemExit):
            self.plan(["--coil", "/s/coil"])

    def test_every_flag_given_to_the_driver_is_one_it_parses(self):
        known = self.driver_flags()
        self.assertIn("--graceful", known)
        directory = tempfile.mkdtemp()
        kept = (run.default_chains, run.default_compose)
        run.default_chains = run.default_compose = os.path.join(directory, "absent")
        try:
            for extra in ([], ["--l1", "http://a", "--l1-beacon", "http://b"], ["--network", "base-sepolia", "--until", "5"]):
                own, args, home, snapshot = self.plan(["--datadir", directory] + extra)
                args.genesis = os.path.join(directory, "genesis.json")
                command, anchor, header = run.plan(args, "node_driver")
                given = [word for word in command[1:] if word.startswith("--")]
                self.assertIn("--graceful", given)
                self.assertEqual([word for word in given if word not in known], [])
                nodes = [command[at + 1] for at, word in enumerate(command) if word == "--bootnode"]
                self.assertEqual(nodes, run.enodes(os.path.join(launch.root, "fixtures", own.network, "bootnodes.txt"), "", ""))
                self.assertNotIn("--peer", given)
        finally:
            run.default_chains, run.default_compose = kept
            shutil.rmtree(directory)

    def test_an_unknown_flag_is_refused(self):
        with self.assertRaises(SystemExit):
            with contextlib_silence():
                self.plan(["--datadir", "/tmp/x", "--no-such-flag"])


class contextlib_silence:
    def __enter__(self):
        self.kept = sys.stderr
        sys.stderr = io.StringIO()

    def __exit__(self, *exc):
        sys.stderr = self.kept
        return False


class Bundled(unittest.TestCase):
    def test_each_genesis_archive_is_the_file_its_hash_names_and_belongs_to_its_chain(self):
        for network, chain_id in CHAIN_IDS.items():
            directory = tempfile.mkdtemp()
            try:
                path = launch.genesis_file(network, directory)
                data = launch.read(path, "rb")
                self.assertEqual(hashlib.sha256(data).hexdigest(), launch.GENESIS_SHA256[network])
                genesis = json.loads(data)
                self.assertEqual(genesis["config"]["chainId"], chain_id)
                self.assertGreater(len(genesis["alloc"]), 1000)
                stamp = os.stat(path).st_mtime_ns
                self.assertEqual(launch.genesis_file(network, directory), path)
                self.assertEqual(os.stat(path).st_mtime_ns, stamp)
                launch.write(path, b" ", "ab")
                launch.genesis_file(network, directory)
                self.assertEqual(launch.read(path, "rb"), data)
            finally:
                shutil.rmtree(directory)

    def test_a_changed_archive_is_refused(self):
        kept = launch.root
        directory = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(directory, "fixtures", "base-mainnet"))
            with gzip.open(os.path.join(directory, "fixtures", "base-mainnet", "genesis.json.gz"), "wb") as out:
                out.write(b'{"config":{"chainId":8453},"alloc":{}}')
            launch.root = directory
            with self.assertRaises(SystemExit) as refusal:
                launch.genesis_file("base-mainnet", directory)
            self.assertIn("sha256", str(refusal.exception))
            self.assertFalse(os.path.exists(os.path.join(directory, "genesis.json")))
        finally:
            launch.root = kept
            shutil.rmtree(directory)

    def test_each_network_has_bootnodes_and_they_differ(self):
        seen = {}
        for network in CHAIN_IDS:
            nodes = run.enodes(os.path.join(launch.root, "fixtures", network, "bootnodes.txt"), "", "")
            self.assertGreaterEqual(len(nodes), 2)
            seen[network] = set(nodes)
        self.assertFalse(seen["base-mainnet"] & seen["base-sepolia"])

    def test_a_datadir_belongs_to_one_network_and_one_process(self):
        directory = tempfile.mkdtemp()
        try:
            launch.claim_network("base-sepolia", directory)
            launch.claim_network("base-sepolia", directory)
            with self.assertRaises(SystemExit):
                launch.claim_network("base-mainnet", directory)
            held = launch.lock(directory)
            with self.assertRaises(SystemExit) as refusal:
                launch.lock(directory)
            self.assertIn(str(os.getpid()), str(refusal.exception))
            held.close()
            launch.lock(directory).close()
        finally:
            shutil.rmtree(directory)


if __name__ == "__main__":
    unittest.main()
