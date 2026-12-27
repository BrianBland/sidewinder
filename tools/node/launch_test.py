import argparse
import contextlib
import gzip
import hashlib
import http.server
import importlib.util
import io
import json
import os
import re
import shutil
import signal
import subprocess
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
    time.sleep(0.4 if mode == "slow" else 0)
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
if mode == "ends":
    sys.exit(0)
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

    def supervise(self, mode, signals=0, view=None, gap=0.5):
        out = io.StringIO()
        log = launch.Log(os.path.join(self.directory, "log"))

        def interrupt():
            deadline = time.time() + 20
            while "READY" not in launch.read(log.path) and time.time() < deadline:
                log.flush()
                time.sleep(0.05)
            for _ in range(signals):
                os.kill(os.getpid(), signal.SIGINT)
                time.sleep(gap)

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

    def test_a_signal_sent_twice_at_once_is_one_interrupt(self):
        code, shown, logged = self.supervise("slow", signals=2, gap=0.02)
        self.assertEqual(code, 0)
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


class StartedAgain(Harness):
    def setUp(self):
        super().setUp()
        self.usual = (launch.QUICK_SECONDS, launch.LONGEST_REST)
        launch.LONGEST_REST = 0

    def tearDown(self):
        launch.QUICK_SECONDS, launch.LONGEST_REST = self.usual
        super().tearDown()

    def modes(self, first, then, quick):
        launch.QUICK_SECONDS, out, asked = quick, io.StringIO(), []
        log = launch.Log(os.path.join(self.directory, "log"))

        def again():
            asked.append(1)
            return [sys.executable, "-I", self.script, then(len(asked))], launch.Raw()

        code = launch.supervise([sys.executable, "-I", self.script, first], log, launch.Raw(), out, again)
        log.close()
        return code, len(asked), launch.read(log.path)

    def test_a_node_that_dies_after_running_is_started_again(self):
        code, asked, logged = self.modes("crash", lambda count: "crash" if count < 3 else "ends", 0)
        self.assertEqual((code, asked), (0, 3))
        self.assertEqual(logged.count("Starting the node again"), 3)

    def test_a_node_that_never_ran_is_not(self):
        code, asked, logged = self.modes("crash", lambda count: "ends", 60)
        self.assertEqual((code, asked), (1, 0))

    def test_a_node_that_refuses_a_block_is_not(self):
        code, asked, logged = self.modes("mismatch", lambda count: "ends", 0)
        self.assertEqual((code, asked), (1, 0))

    def test_a_node_that_keeps_dying_at_its_start_is_given_up(self):
        def later(count):
            launch.QUICK_SECONDS = 60
            return "crash"

        code, asked, logged = self.modes("crash", later, 0)
        self.assertEqual((code, asked), (1, launch.MOST_QUICK_ENDS))
        self.assertIn("is not started again", logged)

    def test_an_interrupt_while_it_waits_ends_the_wait(self):
        launch.LONGEST_REST = 30
        threading.Timer(0.6, lambda: os.kill(os.getpid(), signal.SIGINT)).start()
        began = time.time()
        code, asked, logged = self.modes("crash", lambda count: "ends", 0)
        self.assertEqual((code, asked), (1, 0))
        self.assertLess(time.time() - began, 20)


class Sizing(unittest.TestCase):
    def test_caches_never_take_more_than_half_of_memory(self):
        for megabytes in list(range(5120, 70000, 517)) + [96 << 10, 128 << 10, 512 << 10, 2 << 20]:
            for cores in (1, 2, 4, 8, 16, 32, 128):
                sizes = launch.sizing(cores, megabytes << 20)
                spent = sizes["pool_gb"] * 1024 + sizes["value_mb"] + sizes["sieve_mb"] + sizes["jit_mb"] + launch.CODE_CACHE_MB
                self.assertEqual(spent, sizes["cache_mb"])
                self.assertTrue(sizes["fits"], megabytes)
                self.assertLessEqual(spent, megabytes // 2, (megabytes, sizes))
                self.assertGreaterEqual(sizes["pool_gb"], 1)
                if megabytes >= 16 << 10:
                    self.assertLessEqual(spent + sizes["arena_gb"] * 1024 + sizes["rest_mb"], megabytes, (megabytes, sizes))
                    self.assertTrue(sizes["arena_gb"] == 48 or spent + (sizes["arena_gb"] + 1) * 1024 + sizes["rest_mb"] > megabytes, (megabytes, sizes))
                self.assertTrue(2 <= sizes["parallel"] <= 8 and sizes["parallel"] <= max(2, cores))
                self.assertTrue(1 <= sizes["root_lanes"] <= 8)

    def test_a_large_machine_gets_the_sizes_the_authors_follow_with(self):
        sizes = launch.sizing(32, 125 << 30)
        self.assertEqual((sizes["pool_gb"], sizes["value_mb"], sizes["sieve_mb"], sizes["jit_mb"], sizes["parallel"], sizes["lookahead"]), (16, 2048, 4096, 512, 8, 32))

    def test_a_node_that_serves_rpc_fits_the_machine_it_was_sized_for(self):
        for megabytes in list(range(7168, 70000, 517)) + [128 << 10, 512 << 10]:
            for cores in (2, 4, 8, 16, 64):
                for l1_net_mb in (0, launch.L1_NET_MB):
                    sizes = launch.sizing(cores, megabytes + l1_net_mb << 20, True, l1_net=l1_net_mb > 0)
                    self.assertTrue(sizes["fits"], (megabytes, sizes))
                    self.assertLessEqual(sizes["need_mb"], megabytes + l1_net_mb, (megabytes, sizes))

    def test_the_estimate_covers_what_the_node_counted_on_three_machines(self):
        large = {"pool_gb": 2, "rpc_history_mb": 1024, "rpc_workers": 4, "rpc_history_gb": 64, "state_history_gb": 32, "proof_history_gb": 0, "rpc_answer_mb": 16}
        small = {"pool_gb": 1, "rpc_history_mb": 64, "rpc_workers": 2, "rpc_history_gb": 1, "state_history_gb": 1, "proof_history_gb": 0, "rpc_answer_mb": 16}
        ethereum = {"pool_gb": 1, "rpc_history_mb": 64, "rpc_workers": 4, "rpc_history_gb": 13, "state_history_gb": 6, "proof_history_gb": 0, "rpc_answer_mb": 64}
        for sizes, rpc, checkpoint in ((large, 3779, 1280), (small, 1698, 640), (ethereum, 2657, 640)):
            self.assertTrue(rpc <= launch.rpc_mb(sizes) <= rpc + 2, launch.rpc_mb(sizes))
            self.assertTrue(checkpoint <= launch.checkpoint_mb(sizes["pool_gb"]) <= checkpoint + 1)

    def test_the_transaction_pool_of_an_ethereum_node_takes_only_what_is_left(self):
        for megabytes in list(range(8192, 70000, 517)) + [128 << 10]:
            for cores in (4, 64):
                sizes = launch.sizing(cores, megabytes << 20, True, 1000, True)
                self.assertTrue(sizes["fits"], (megabytes, sizes))
                self.assertLessEqual(sizes["need_mb"], megabytes, (megabytes, sizes))
                self.assertTrue(32 <= sizes["txpool_mb"] <= 256 and 64 <= sizes["txpool_blob_mb"] <= 1024, (megabytes, sizes))
                for name, most in (("txpool_mb", 256), ("txpool_blob_mb", 1024)):
                    self.assertTrue(sizes[name] == most or sizes["need_mb"] + sizes[name] > megabytes, (megabytes, name, sizes))
                self.assertTrue(sizes["proof_history_gb"] == 1 or megabytes < 8800, megabytes)
        self.assertEqual([launch.sizing(16, gigabytes << 30, True, 1000, True)["txpool_blob_mb"] for gigabytes in (32, 125)], [1024, 1024])
        self.assertEqual(launch.sizing(16, 32 << 30, True)["proof_history_gb"], 0)

    def test_too_little_memory_is_reported_not_hidden(self):
        self.assertFalse(launch.sizing(4, 2 << 30)["fits"])

    def test_more_memory_never_shrinks_a_cache(self):
        previous = launch.sizing(8, 4 << 30)
        for gigabytes in range(5, 200):
            sizes = launch.sizing(8, gigabytes << 30)
            for name in ("pool_gb", "value_mb", "sieve_mb", "jit_mb"):
                self.assertGreaterEqual(sizes[name], previous[name], (gigabytes, name))
            self.assertGreaterEqual(sizes["arena_gb"] + 1, previous["arena_gb"], gigabytes)
            previous = sizes

    def test_the_tops_of_the_trie_get_what_the_caches_leave(self):
        self.assertEqual([launch.sizing(32, gigabytes << 30)["arena_gb"] for gigabytes in (8, 16, 32, 48, 64, 125)], [1, 3, 12, 23, 34, 48])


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

    def test_a_checkpoint_makes_base_read_l1_from_its_own_network(self):
        home = tempfile.mkdtemp()
        self.assertEqual(self.plan(["--datadir", home])[1].l1, "")
        own, args, _, _ = self.plan(["--datadir", home, "--checkpoint", "0x" + "ab" * 32])
        self.assertEqual((args.l1, args.l1_dir, args.l1_checkpoint), ("network", home + "/l1", "0x" + "ab" * 32))
        command = lambda args: run.plan(argparse.Namespace(**{**vars(args), "genesis": "genesis.json"}), "driver")[0]
        words = command(args)
        self.assertEqual([words[words.index(name) + 1] for name in ("--l1", "--l1-dir", "--l1-checkpoint")], ["network", home + "/l1", "0x" + "ab" * 32])
        launch.keep_root(home, own.checkpoint)
        self.assertEqual(command(self.plan(["--datadir", home])[1]), words)
        self.assertEqual(self.plan(["--datadir", home, "--l1", "http://x"])[1].l1, "http://x")
        with self.assertRaises(SystemExit):
            self.plan(["--datadir", home, "--l1=http://x", "--checkpoint", "0x" + "ab" * 32])
        self.assertEqual(command(self.plan(["--datadir", home, "--l1", "network"])[1]), words)
        given = os.path.join(home, "l1", "given")
        old = "0x%s %d\n" % ("ab" * 32, time.time() - 5 * 86_400)
        for text in (old, "contradicted\n"):
            with open(given, "w") as handle:
                handle.write(text)
            with self.assertRaises(SystemExit):
                self.plan(["--datadir", home])
            self.assertEqual(command(self.plan(["--datadir", home, "--checkpoint", "0x" + "ab" * 32])[1]), words)
        with open(given, "w") as handle:
            handle.write(old)
        open(os.path.join(home, "l1", "checkpoint"), "w").close()
        self.assertEqual(command(self.plan(["--datadir", home])[1]), words)
        os.unlink(given)
        for wrong in (["--l1", "network"], ["--checkpoint", "0x12"], ["--checkpoint", "ab" * 33], ["--checkpoint", "xy" * 32]):
            with self.assertRaises(SystemExit):
                self.plan(["--datadir", home, *wrong])
        shutil.rmtree(home)

    def test_a_file_that_is_already_right_is_left_alone(self):
        path = os.path.join(tempfile.mkdtemp(), "Cargo.toml")
        run.put(path, "[package]\n")
        os.utime(path, (1000, 1000))
        run.put(path, "[package]\n")
        self.assertEqual(os.stat(path).st_mtime, 1000)
        run.put(path, "[package]!")
        self.assertEqual(launch.read(path), "[package]!")
        self.assertNotEqual(os.stat(path).st_mtime, 1000)
        shutil.rmtree(os.path.dirname(path))

    def test_until_syncs_and_stops_instead_of_following(self):
        own, args, home, snapshot = self.plan(["--datadir", "/tmp/x", "--until", "1000"])
        self.assertFalse(args.follow)
        self.assertEqual(args.until, 1000)

    def test_defaults_follow_with_the_jit_at_16_and_run_for_ever(self):
        own, args, home, snapshot = self.plan(["--datadir", "/tmp/x"])
        self.assertEqual(args.jit, 16)
        self.assertGreater(args.parallel, 0)
        self.assertGreaterEqual(args.duration, 10 * 365 * 86400)
        self.assertLess(args.duration * 1000 * 1_000_000, 1 << 63)
        self.assertGreater(args.count, 1 << 32)

    def test_the_saved_block_comes_from_the_newer_whole_state_file(self):
        self.assertEqual(run.checksum(b"the state file a save ends with"), 0x8f9cd2f5b70e528a)
        prefix = os.path.join(tempfile.mkdtemp(), "head")
        word = lambda value: value.to_bytes(8, "little")
        def state(block, epoch):
            body = word(run.STATE_MAGICS[1 if epoch else 0]) + word(block) + bytes(104 + 16)
            body += (word(epoch) + word(0) if epoch else b"") + word(0)
            return body + word(run.checksum(body))
        def put(suffix, data):
            with open(prefix + suffix, "wb") as handle:
                handle.write(data)
        self.assertIsNone(run.persisted_block(prefix))
        put(".fstate1", state(5, 0))
        self.assertIsNone(run.persisted_block(prefix))
        put(".fstate", state(7, 0))
        self.assertEqual(run.persisted_block(prefix), 7)
        side = state(8, 0)
        journal = word(run.JOURNAL_MAGIC) + word(8) + word(0) + word(len(side)) + word(0) + side
        put(".fjournal", journal[:-1])
        self.assertEqual(run.persisted_block(prefix), 7)
        put(".fjournal", journal)
        self.assertEqual(run.persisted_block(prefix), 8)
        put(".fstate1", state(9, 1))
        self.assertEqual(run.persisted_block(prefix), 9)
        put(".fjournal", b"")
        put(".fstate", state(12, 2))
        self.assertEqual(run.persisted_block(prefix), 12)
        put(".fstate1", state(15, 3)[:-9] + b"\x01" + state(15, 3)[-8:])
        self.assertEqual(run.persisted_block(prefix), 12)
        put(".fstate1", state(15, 3))
        self.assertEqual(run.persisted_block(prefix), 15)
        put(".fstate1", bytes(4096) + state(15, 3)[4096:])
        put(".fstate", bytes(8) + state(12, 2)[8:])
        self.assertIsNone(run.persisted_block(prefix))
        shutil.rmtree(os.path.dirname(prefix))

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
            for extra in ([], ["--l1", "http://a", "--l1-beacon", "http://b"], ["--network", "base-sepolia", "--until", "5"], ["--metrics", "0.0.0.0:9100", "--rpc-listen", "8545"], ["--engine-listen", "8551", "--rpc-listen", "8545", "--engine-workers", "3"]):
                own, args, home, snapshot = self.plan(["--datadir", directory] + extra)
                args.genesis = os.path.join(directory, "genesis.json")
                command, anchor, header = run.plan(args, "node_driver")
                given = [word for word in command[1:] if word.startswith("--")]
                self.assertIn("--graceful", given)
                self.assertEqual([word for word in given if word not in known], [])
                if "--engine-listen" in extra:
                    self.assertNotIn("--follow", given)
                    self.assertNotIn("--engine-parent", given)
                    self.assertIn("--rpc-history-gb", given)
                    self.assertIn("--state-history-gb", given)
                    self.assertEqual([command[command.index(flag) + 1] for flag in ("--rpc-listen", "--engine-workers")], ["8545", "3"])
                else:
                    self.assertEqual("--follow" in given, "--until" not in extra)
                nodes = [command[at + 1] for at, word in enumerate(command) if word == "--bootnode"]
                self.assertEqual(nodes, run.enodes(os.path.join(launch.root, "fixtures", own.network, "bootnodes.txt"), "", ""))
                self.assertNotIn("--peer", given)
        finally:
            run.default_chains, run.default_compose = kept
            shutil.rmtree(directory)

    def test_metrics_are_served_only_where_the_user_asked(self):
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        for given, wanted in (([], []), (["--metrics", "0.0.0.0:9100"], ["0.0.0.0:9100"]), (["--metrics-listen", "9100"], ["9100"])):
            own, args, home, snapshot = self.plan(["--datadir", directory] + given)
            args.genesis = os.path.join(directory, "genesis.json")
            command, anchor, header = run.plan(args, "node_driver")
            self.assertEqual([command[at + 1] for at, word in enumerate(command) if word == "--metrics-listen"], wanted)

    def test_an_unknown_flag_is_refused(self):
        with self.assertRaises(SystemExit):
            with contextlib_silence():
                self.plan(["--datadir", "/tmp/x", "--no-such-flag"])


def tool(*path):
    name = "tool_" + "_".join(path).replace(".", "_")
    spec = importlib.util.spec_from_file_location(name, os.path.join(launch.root, "tools", *path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Profiles(unittest.TestCase):
    def setUp(self):
        self.place = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.place, "profile"))
        self.kept, run.here = run.here, self.place

    def tearDown(self):
        run.here = self.kept
        os.environ.pop("SW_NODE_PROFILE", None)
        shutil.rmtree(self.place)

    def test_a_profile_serves_only_the_rustc_release_it_is_named_after(self):
        for release in ("1.99.1", "1.100.1"):
            with gzip.open(os.path.join(self.place, "profile", "rustc-%s.profdata.gz" % release), "wb") as handle:
                handle.write(b"counts")
        self.assertEqual(run.profiled_releases(), ["1.99.1", "1.100.1"])
        self.assertTrue(run.profile_for("1.100.1").endswith("rustc-1.100.1.profdata.gz"))
        self.assertEqual(run.profile_for("1.100.0"), "")
        os.environ["SW_NODE_PROFILE"] = "off"
        self.assertEqual(run.profile_for("1.100.1"), "")

    def test_without_profiles_nothing_is_offered(self):
        os.rmdir(os.path.join(self.place, "profile"))
        self.assertEqual(run.profiled_releases(), [])


class RethStandIn(http.server.BaseHTTPRequestHandler):
    answers = {}

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["content-length"])))
        body = json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": self.answers.get(request["method"])}).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *arguments):
        pass


class Snapshots(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.directory)

    def asked(self, answers):
        RethStandIn.answers = answers
        server = http.server.HTTPServer(("127.0.0.1", 0), RethStandIn)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return tool("import", "run.py").hashing_block("http://127.0.0.1:%d" % server.server_address[1])

    def test_the_import_block_is_where_both_hashing_stages_stand(self):
        stages = [{"name": "Execution", "block": "0x30"}, {"name": "AccountHashing", "block": "0x2a"}, {"name": "StorageHashing", "block": "0x2a"}]
        self.assertEqual(self.asked({"eth_syncing": {"stages": stages}}), 42)

    def test_hashing_stages_at_different_blocks_stop_the_import(self):
        stages = [{"name": "AccountHashing", "block": "0x2a"}, {"name": "StorageHashing", "block": "0x29"}]
        with self.assertRaises(SystemExit) as stopped:
            self.asked({"eth_syncing": {"stages": stages}})
        self.assertIn("differ", str(stopped.exception))

    def test_a_node_that_is_not_syncing_is_taken_at_its_head(self):
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            self.assertEqual(self.asked({"eth_syncing": False, "eth_blockNumber": "0x10"}), 16)
        self.assertIn("block 16", said.getvalue())

    def test_a_node_that_is_not_there_is_named_in_the_refusal(self):
        with self.assertRaises(SystemExit) as stopped:
            tool("import", "run.py").hashing_block("http://127.0.0.1:1")
        self.assertIn("http://127.0.0.1:1", str(stopped.exception))
        self.assertIn("--rpc", str(stopped.exception))

    def test_the_frontier_takes_its_root_from_the_checked_import(self):
        rootd = tool("rootd", "run.py")
        snapshot = os.path.join(self.directory, "mainnet-7")
        os.makedirs(snapshot)
        launch.write(os.path.join(snapshot, "coil.pages"), "")
        with self.assertRaises(SystemExit) as stopped:
            rootd.frontier_plan(["--store", os.path.join(snapshot, "coil"), "--out", os.path.join(self.directory, "r", "state")])
        self.assertIn("--expected", str(stopped.exception))
        launch.write(snapshot + ".READY", "0x" + "ab" * 32 + "\n")
        store, out, flags = rootd.frontier_plan(["--store", os.path.join(snapshot, "coil"), "--out", os.path.join(self.directory, "r", "state"), "--threads", "3"])
        self.assertEqual(flags[flags.index("--expected") + 1], "ab" * 32)
        self.assertEqual(flags[flags.index("--threads") + 1], "3")
        self.assertEqual((store, out), (os.path.join(snapshot, "coil"), os.path.join(self.directory, "r", "state")))
        store, out, flags = rootd.frontier_plan(["--store", os.path.join(snapshot, "coil"), "--out", "x", "--expected", "0x" + "cd" * 32])
        self.assertEqual(flags[flags.index("--expected") + 1], "cd" * 32)

    def test_a_snapshot_that_is_not_there_is_refused_before_anything_is_built(self):
        with self.assertRaises(SystemExit) as stopped:
            tool("rootd", "run.py").frontier_plan(["--store", os.path.join(self.directory, "none", "coil"), "--out", "x"])
        self.assertIn("no snapshot", str(stopped.exception))

    def test_the_launcher_hands_import_and_frontier_to_their_tools(self):
        for command, word in ((["import", "--help"], "--db FILE"), (["frontier", "--help"], "--store P")):
            done = subprocess.run([sys.executable, "-I", os.path.join(launch.root, "sidewinder")] + command, capture_output=True, text=True)
            self.assertIn(word, done.stdout + done.stderr)
        missing = subprocess.run([sys.executable, "-I", os.path.join(launch.root, "sidewinder"), "import", "--db", os.path.join(self.directory, "mdbx.dat")], capture_output=True, text=True)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("no reth database", missing.stderr)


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
