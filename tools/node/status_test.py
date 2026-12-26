import io
import os
import sys
import unittest

here = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, here)
import launch
import launch_test
import status


class Readable(launch_test.Harness):
    def readable(self, mode, signals=0):
        return self.supervise(mode, signals, status.Readable(0.0))

    def test_progress_is_one_readable_line_and_the_raw_lines_go_to_the_log(self):
        code, shown, logged = self.readable("mismatch")
        self.assertIn("state on disk is at block 500", shown)
        self.assertIn("block 850  8,150 behind  50 blocks/s  20 Mgas/s  peers 7+0", shown)
        self.assertNotIn("t_ms=", shown)
        self.assertIn("P\tt_ms=10000", logged)
        self.assertIn("START\t", logged)

    def test_a_block_that_does_not_reproduce_is_named_as_the_reason(self):
        code, shown, logged = self.readable("mismatch")
        self.assertEqual(code, 1)
        self.assertIn("STOPPED by the node itself: 851 verification mismatch", shown)
        self.assertIn("last good block, 850", shown)

    def test_one_interrupt_stops_cleanly_and_says_where(self):
        code, shown, logged = self.readable("clean", 1)
        self.assertEqual(code, 0)
        self.assertIn("stopping:", shown)
        self.assertIn("stopped cleanly at block 777", shown)
        self.assertIn("I\tstopping\tsignal=15", logged)

    def test_a_second_interrupt_kills_and_says_what_that_costs(self):
        code, shown, logged = self.readable("deaf", 2)
        self.assertEqual(code, 1)
        self.assertIn("killed before the state was written", shown)

    def test_a_dead_node_leaves_its_last_words(self):
        code, shown, logged = self.readable("crash")
        self.assertEqual(code, 1)
        self.assertIn("the node process died (signal 4)", shown)
        self.assertIn("panicked: coil overlay", shown)


class Swapped(unittest.TestCase):
    def shown(self, swapped):
        measured, status.memory_mb = status.memory_mb, lambda pid: (512, swapped)
        self.addCleanup(setattr, status, "memory_mb", measured)
        readable, out = status.Readable(0.0), io.StringIO()
        for _ in range(3):
            readable.show("P\tt_ms=5000\tpeers=20\tpeer_latest=1000\tfetched=1\tqueued=0\tverified=1\thead=1000\texec_s=0.1\tmgas=1.0\n", 0, out)
        return out.getvalue()

    def test_memory_in_swap_is_in_every_line_and_explained_once(self):
        shown = self.shown(6400)
        self.assertEqual((shown.count("memory 0.5 GB, 6.2 GB more in swap"), shown.count("moved memory of the node to swap")), (3, 1))
        self.assertNotIn("swap", self.shown(100))

    def test_the_memory_of_a_process_is_read_from_the_system(self):
        resident, swapped = status.memory_mb(os.getpid())
        self.assertTrue(1 < resident < 4096 and swapped >= 0)
        self.assertEqual(status.memory_mb(0), (0, 0))


class Following(unittest.TestCase):
    def test_at_the_tip_the_line_says_so_with_the_delay_and_the_safe_head(self):
        seen = status.Status()
        seen.take("P\tt_ms=5000\tpeers=20\tpeer_latest=1000\tfetched=1\tqueued=0\tverified=1\thead=1000\texec_s=0.1\tmgas=1.0\n")
        seen.take("C\tgossip=5\tcl_established=3\tcl_conns=4\n")
        seen.take("G\t1001\t12\t3.100\treceive_to_commit_ms\t9\tslot_to_commit_ms\t412\tka\t0\n")
        seen.take("S\t900\t0xaa\tl1\t77\tfinalized\t650\tbehind\t101\n")
        line = seen.line(2048)
        self.assertIn("block 1,001  at the tip, 412 ms after its timestamp", line)
        self.assertIn("peers 20+3", line)
        self.assertIn("safe 900  finalized 650", line)
        self.assertIn("memory 2.0 GB", line)

    def test_a_builder_says_what_it_built_and_what_waits(self):
        seen = status.EngineStatus()
        for line in ("I\tcoil\thead\t41\troots_block\t41", "I\tengine\tlistening\t127.0.0.1:8551", "E\twarm\t42\tpool\t7\tkept\t0",
                     "E\tbuild\t42\t0xaa\tcause\tattributes\tpool\t9\ttxs\t3", "E\timport\t42\t0xaa\tsealed\ttxs\t3\tgas\t63000\ttotal\t0.412\trecover\t0.001",
                     "E\timport\t43\t0xbb\texecuted\ttxs\t3\tgas\t63000\ttotal\t2.250\trecover\t0.001"):
            seen.take(line + "\n")
        self.assertEqual(seen.events, ["block 41. Waiting for the consensus client at http://127.0.0.1:8551"])
        self.assertIn("block 43  1 built here, 1 from elsewhere, the slowest checked in 2.2 ms  9 transactions waiting", seen.line(0))
        self.assertIn("block 43  0 built here, 0 from elsewhere", seen.line(0))
        seen.take("E\tunwind\t43\t0xbb\n")
        seen.take("E\timport_error\t42\tstate root\n")
        self.assertEqual((seen.head, seen.last_error, len(seen.events)), (42, "import_error 42 state root", 3))

    def test_before_the_first_report_it_says_it_is_starting(self):
        self.assertIn("starting, looking for peers", status.Status().line(0))

    def test_an_ethereum_node_says_where_others_reach_it(self):
        seen = status.EthereumStatus()
        seen.take("I\tp2p\tlistening\t%s\t30303\n" % ("ab" * 64))
        self.assertEqual(seen.events, ["peers find this node at enode://%s@<its address>:30303" % ("ab" * 64)])

    def test_reorgs_and_l1_notes_become_events(self):
        seen = status.Status()
        seen.take("R\trival\tfrom\t10\tto\t8\t0xaa\treplaced\t2\n")
        seen.take("I\tl1_start\tassumed_safe\t5\thead\t10\n")
        self.assertEqual(len(seen.events), 2)
        self.assertIn("change of course: rival from 10 to 8", seen.events[0])


if __name__ == "__main__":
    unittest.main()
