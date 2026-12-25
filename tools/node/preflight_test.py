import io
import os
import shutil
import sys
import tempfile
import unittest

here = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, here)
import launch
import preflight


class Preflight(unittest.TestCase):
    def test_another_platform_gets_one_plain_refusal(self):
        kept = sys.platform
        sys.platform = "darwin"
        try:
            lines = preflight.preflight("", "base-mainnet", launch.machine())
        finally:
            sys.platform = kept
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0][0], preflight.FAIL)
        self.assertIn("x86-64 Linux only", lines[0][2])
        self.assertFalse(preflight.report(lines, io.StringIO()))

    def test_this_machine_gets_one_line_for_each_thing_looked_at(self):
        directory = tempfile.mkdtemp(dir=os.environ.get("SW_TEST_DIR"))
        try:
            lines = preflight.preflight(directory, "base-sepolia", launch.machine())
        finally:
            shutil.rmtree(directory)
        names = [name for _, name, _ in lines if name != "trim"]
        self.assertEqual(names, ["platform", "cpu", "kernel", "io_uring", "open files", "memlock", "memory", "disk", "binary", "rust", "clock"])
        for level, name, text in lines:
            self.assertIn(level, (preflight.OK, preflight.WARN, preflight.FAIL))
            self.assertNotIn("\n", text)
            if level != preflight.OK:
                self.assertRegex(text, r"[.:]")

    def test_only_an_ssd_with_many_writes_and_no_trim_is_named(self):
        def drive(sectors, trims):
            return "  10 0 80 5 20 0 %d 9 0 3 14 %d 0 0 0 0 0\n" % (sectors, trims)

        many = 3 * preflight.MANY_WRITES // 512
        self.assertEqual(preflight.untrimmed(drive(many, 0), 1 << 30, 0), 3 * preflight.MANY_WRITES)
        self.assertEqual(preflight.untrimmed(drive(many, 1), 1 << 30, 0), 0)
        self.assertEqual(preflight.untrimmed(drive(many // 4, 0), 1 << 30, 0), 0)
        self.assertEqual(preflight.untrimmed(drive(many, 0), 0, 0), 0)
        self.assertEqual(preflight.untrimmed(drive(many, 0), 1 << 30, 1), 0)
        self.assertEqual(preflight.untrimmed("1 2 3 4 5 6 %d 8 9 10 11" % many, 1 << 30, 0), 0)
        self.assertEqual(preflight.untrimmed_drive("/proc"), 0)

    def test_a_trim_is_looked_for_on_the_drives_below_an_array(self):
        system = tempfile.mkdtemp(dir=os.environ.get("SW_TEST_DIR"))
        many = 3 * preflight.MANY_WRITES // 512

        def put(path, text):
            os.makedirs(os.path.dirname(os.path.join(system, path)), exist_ok=True)
            with open(os.path.join(system, path), "w") as file:
                file.write(text)

        def drive(name, trims):
            put("block/%s/%sp1/stat" % (name, name), " ".join("%d" % {6: many, 11: trims}.get(at, 5) for at in range(17)))
            put("block/%s/queue/discard_max_bytes" % name, "1073741824")
            put("block/%s/queue/rotational" % name, "0")

        try:
            device = os.stat(system).st_dev
            put("block/md0/stat", " ".join("%d" % {6: 2 * many, 11: 0}.get(at, 5) for at in range(17)))
            for path, target in (("block/md0/slaves/ap1", "block/a/ap1"), ("block/md0/slaves/bp1", "block/b/bp1"), ("dev/block/%d:%d" % (os.major(device), os.minor(device)), "block/md0")):
                os.makedirs(os.path.dirname(os.path.join(system, path)), exist_ok=True)
                os.symlink(os.path.join(system, target), os.path.join(system, path))
            for trims, expected in ((0, 6 * preflight.MANY_WRITES), (4, 0)):
                drive("a", trims)
                drive("b", trims)
                self.assertEqual(preflight.untrimmed_drive(system, system), expected)
        finally:
            shutil.rmtree(system)

    def test_versions_are_read_from_the_usual_strings(self):
        self.assertEqual(preflight.version_of("rustc 1.84.1 (abc 2025-01-01)"), (1, 84))
        self.assertEqual(preflight.version_of("6.8.0-45-generic"), (6, 8))
        self.assertLess(preflight.version_of("rustc 1.84.1"), preflight.MIN_RUST)
        self.assertEqual(preflight.version_of("none"), (0, 0))

    def test_a_missing_directory_is_judged_by_its_nearest_parent(self):
        self.assertEqual(preflight.existing("/proc/self/no/such/place"), "/proc/self")

    def test_small_memory_and_old_tools_are_said_in_words(self):
        directory = tempfile.mkdtemp(dir=os.environ.get("SW_TEST_DIR"))
        kept = preflight.tool_version
        try:
            machine = {"memory": 6 << 30, "bounded": True, "cores": 4, "sizes": launch.sizing(4, 6 << 30)}
            preflight.tool_version = lambda name: "%s 1.80.0 (old)" % name
            lines = {name: (level, text) for level, name, text in preflight.preflight(directory, "base-mainnet", machine)}
            self.assertEqual(lines["memory"][0], preflight.WARN)
            self.assertIn("6.0 GB (limit of this container or cgroup)", lines["memory"][1])
            self.assertEqual(lines["rust"][0], preflight.FAIL)
            self.assertIn("rustup update", lines["rust"][1])
            preflight.tool_version = lambda name: None
            lines = {name: (level, text) for level, name, text in preflight.preflight(directory, "base-mainnet", machine)}
            self.assertIn("https://rustup.rs", lines["rust"][1])
            machine = {"memory": 2 << 30, "bounded": False, "cores": 4, "sizes": launch.sizing(4, 2 << 30)}
            lines = {name: (level, text) for level, name, text in preflight.preflight(directory, "base-sepolia", machine)}
            self.assertEqual(lines["memory"][0], preflight.FAIL)
        finally:
            preflight.tool_version = kept
            shutil.rmtree(directory)

    def test_a_state_that_cannot_fit_is_refused_before_it_is_fetched(self):
        directory, usage = tempfile.mkdtemp(dir=os.environ.get("SW_TEST_DIR")), shutil.disk_usage
        free = lambda gigabytes: lambda place: usage(place)._replace(free=gigabytes << 30)

        def levels(gigabytes, trie_mb):
            machine = {"memory": gigabytes << 30, "bounded": False, "cores": 8, "sizes": launch.sizing(8, gigabytes << 30, True, trie_mb)}
            return {name: level for level, name, _ in preflight.preflight(directory, "sepolia", machine)}

        try:
            shutil.disk_usage = free(preflight.FETCHED_GB["sepolia"] - 1)
            self.assertEqual([levels(gigabytes, 2500)["memory"] for gigabytes in (8, 12)], [preflight.FAIL, preflight.OK])
            self.assertEqual(levels(12, 2500)["disk"], preflight.FAIL)
            launch.write(os.path.join(directory, "anchor"), "")
            self.assertEqual(levels(12, 2500)["disk"], preflight.WARN)
        finally:
            shutil.disk_usage = usage
            shutil.rmtree(directory)

    def test_a_place_without_direct_io_is_refused(self):
        if not os.path.isdir("/dev/shm") or preflight.direct_refused("/dev/shm") is None:
            self.skipTest("no tmpfs that refuses direct I/O here")
        lines = {name: (level, text) for level, name, text in preflight.preflight("/dev/shm", "base-sepolia", launch.machine())}
        self.assertEqual(lines["disk"][0], preflight.FAIL)
        self.assertIn("direct I/O", lines["disk"][1])


if __name__ == "__main__":
    unittest.main()
