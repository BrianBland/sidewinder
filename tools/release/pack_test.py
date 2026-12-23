import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

here = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, here)
import pack
import packed
import smoke

sys.path.insert(0, os.path.join(pack.root, "tools", "node"))
import launch
import preflight

FAKE_NODE = """#!/usr/bin/env python3
import signal, sys, time
NEEDS = "GLIBC_2.9 GLIBC_%s GLIBC_2.17"
LEVEL = "%s"
def stop(number, frame):
    sys.stdout.write("I\\tstopping\\tsignal=%%d\\nF\\thead\\t0\\t0xab\\nF\\thalted\\t-\\n" %% number)
    sys.stdout.flush()
    sys.exit(0)
signal.signal(signal.SIGINT, signal.SIG_IGN)
signal.signal(signal.SIGTERM, stop)
if "--mute" not in LEVEL:
    sys.stdout.write("I\\tgenesis\\tinitialized\\t0xab\\troot=0xcd\\taccounts=1\\n")
sys.stdout.write("I\\tfake\\t" + LEVEL + "\\t" + " ".join(sys.argv[1:]) + "\\n")
sys.stdout.flush()
if "--until" in sys.argv:
    sys.stdout.write("F\\thead\\t0\\t0xab\\nF\\thalted\\t-\\n")
    sys.exit(0)
time.sleep(60)
"""
WHOLE_V4 = set(packed.V3_FLAGS) | set(packed.V4_FLAGS)
WIDEST = WHOLE_V4 | set(packed.WIDE_FLAGS)


class Tree(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(dir=os.environ.get("SW_TEST_DIR"))
        self.addCleanup(shutil.rmtree, self.directory)
        self.fakes = {}
        for level, needs in (("x86-64-v3", "2.17"), ("x86-64-v4", "2.34"), ("x86-64-v4-wide", "2.28")):
            self.fakes[level] = os.path.join(self.directory, level)
            launch.write(self.fakes[level], FAKE_NODE % (needs, level))
            os.chmod(self.fakes[level], 0o755)

    def pack(self, name):
        out = os.path.join(self.directory, name)
        said = io.StringIO()
        kept = sys.stdout, sys.stderr
        sys.stdout = sys.stderr = said
        try:
            code = pack.main(["--out", out] + ["--binary=%s=%s" % item for item in sorted(self.fakes.items())])
        finally:
            sys.stdout, sys.stderr = kept
        self.assertEqual(code, 0)
        names = sorted(name for name in os.listdir(out) if name.endswith(".tar.gz"))
        self.assertEqual(len(names), 1)
        return out, names[0]

    def unpacked(self):
        out, name = self.pack("made")
        place = os.path.join(self.directory, "elsewhere")
        with tarfile.open(os.path.join(out, name)) as tar:
            tar.extractall(place, filter="data")
        tops = os.listdir(place)
        self.assertEqual(tops, [name[:-len(".tar.gz")]])
        return os.path.join(place, tops[0])

    def bare(self):
        tools = os.path.join(self.directory, "path")
        os.makedirs(tools, exist_ok=True)
        if not os.path.exists(os.path.join(tools, "python3")):
            os.symlink(sys.executable, os.path.join(tools, "python3"))
        home = os.path.join(self.directory, "home")
        os.makedirs(home, exist_ok=True)
        self.assertIsNone(shutil.which("cargo", path=tools))
        return {"PATH": tools, "HOME": home}


class Packed(Tree):
    def test_two_packs_of_one_commit_are_the_same_bytes(self):
        first, name = self.pack("one")
        second, again = self.pack("two")
        self.assertEqual(name, again)
        self.assertEqual(launch.read(os.path.join(first, name), "rb"), launch.read(os.path.join(second, name), "rb"))
        digest, listed = launch.read(os.path.join(first, "SHA256SUMS")).split()
        self.assertEqual(listed, name)
        self.assertEqual(digest, hashlib.sha256(launch.read(os.path.join(first, name), "rb")).hexdigest())

    def test_the_archive_is_one_sorted_tree_owned_by_nobody_and_dated_by_the_commit(self):
        out, name = self.pack("made")
        stamp = pack.commit()[1]
        with tarfile.open(os.path.join(out, name)) as tar:
            members = tar.getmembers()
        top = name[:-len(".tar.gz")]
        names = [member.name for member in members]
        self.assertEqual(names, sorted(names))
        self.assertEqual(names[0], top)
        for member in members:
            self.assertTrue(member.name == top or member.name.startswith(top + "/"), member.name)
            self.assertEqual((member.mtime, member.uid, member.gid, member.uname, member.gname), (stamp, 0, 0, "", ""), member.name)
            self.assertNotIn("__pycache__", member.name)
        modes = {member.name[len(top) + 1:]: member.mode for member in members if member.isfile()}
        for needed in ("sidewinder", "bin/node-x86-64-v3", "bin/node-x86-64-v4", "bin/node-x86-64-v4-wide", "bin/release.json", "SHA256SUMS", "QUICKSTART.md", "LICENSE-MIT",
                       "LICENSE-APACHE", "THIRD_PARTY.md", "fixtures/base-sepolia/genesis.json.gz", "fixtures/base-mainnet/bootnodes.txt", "tools/node/launch.py"):
            self.assertIn(needed, modes)
        self.assertEqual([path for path, mode in sorted(modes.items()) if mode == 0o755], ["bin/node-x86-64-v3", "bin/node-x86-64-v4", "bin/node-x86-64-v4-wide", "sidewinder"])
        self.assertFalse([path for path in modes if path.endswith(".rs") or path.startswith("crates/")])

    def test_every_packed_file_is_the_one_its_checksum_names(self):
        top = self.unpacked()
        lines = launch.read(os.path.join(top, "SHA256SUMS")).splitlines()
        listed = {}
        for line in lines:
            digest, path = line.split("  ")
            listed[path] = digest
        found = sorted(os.path.relpath(os.path.join(place, name), top) for place, _, names in os.walk(top) for name in names)
        self.assertEqual(sorted(list(listed) + ["SHA256SUMS"]), sorted(found))
        for path, digest in listed.items():
            self.assertEqual(hashlib.sha256(launch.read(os.path.join(top, path), "rb")).hexdigest(), digest, path)

    def test_every_page_the_front_page_points_to_is_packed(self):
        top = self.unpacked()
        text = launch.read(os.path.join(top, "QUICKSTART.md"))
        links = [link for link in re.findall(r"\]\(([^)#]+)", text) if "://" not in link]
        self.assertIn("docs/NODE.md", links)
        for link in links:
            self.assertTrue(os.path.isfile(os.path.join(top, link)), link)
        self.assertFalse(os.path.exists(os.path.join(top, "docs", "QUICKSTART.md")))

    def test_the_highest_glibc_version_a_binary_names_is_recorded(self):
        self.assertEqual(pack.glibc_needed(b"\0GLIBC_2.9\0GLIBC_2.34\0GLIBC_2.17\0GLIBC_2.3.4\0"), "2.34")
        self.assertIsNone(pack.glibc_needed(b"no versions here"))
        release = json.loads(launch.read(os.path.join(self.unpacked(), "bin", "release.json")))
        self.assertEqual([release["binaries"][level]["glibc"] for level in packed.LEVELS] + [release["glibc"]], ["2.17", "2.34", "2.28", "2.34"])
        self.assertEqual(release["commit"], pack.commit()[0])

    def test_an_unpacked_tree_checks_and_runs_with_nothing_but_python(self):
        top = self.unpacked()
        level = packed.level_of(preflight.cpu_flags())[0]
        if level is None:
            self.skipTest("this CPU is below x86-64-v3")
        data = os.path.join(self.directory, "data")
        check = subprocess.run([os.path.join(top, "sidewinder"), "check", "--network", "base-sepolia", "--datadir", data], env=self.bare(), capture_output=True, text=True)
        self.assertIn("packed %s build" % level, check.stdout)
        self.assertIn("Rust is not needed", check.stdout)
        self.assertNotIn("\nok    rust", check.stdout)
        self.assertNotIn("cargo", check.stdout + check.stderr)
        self.assertRegex(check.stdout, r"glibc +\d+\.\d+ here, the binary needs 2\.(17|34|28) or newer")
        run = subprocess.run([os.path.join(top, "sidewinder"), "run", "--no-check", "--raw", "--until", "5", "--network", "base-sepolia", "--datadir", data], env=self.bare(), capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("using the packed %s binary" % level, run.stdout)
        self.assertIn("I\tfake\t%s\t" % level, run.stdout)
        self.assertNotIn("building", run.stdout)
        self.assertEqual(hashlib.sha256(launch.read(os.path.join(data, "genesis.json"), "rb")).hexdigest(), launch.GENESIS_SHA256["base-sepolia"])
        self.assertIn("--bootnode enode://", launch.read(os.path.join(data, "sidewinder.log")))

    def test_an_unpacked_tree_says_why_it_cannot_build_or_import(self):
        top = self.unpacked()
        for command, word in ((["run", "--build", "--datadir", os.path.join(self.directory, "d")], "without the sources"), (["build"], "without the sources"), (["import", "--help"], "holds only the node")):
            done = subprocess.run([os.path.join(top, "sidewinder")] + command, env=self.bare(), capture_output=True, text=True)
            self.assertNotEqual(done.returncode, 0, command)
            self.assertIn(word, done.stdout + done.stderr)
            self.assertNotIn("Traceback", done.stderr)


class Smoke(Tree):
    def smoke(self, arguments):
        said = io.StringIO()
        kept = sys.stdout
        sys.stdout = said
        try:
            code = smoke.main(arguments + ["--seconds", "1", "--place", os.path.join(self.directory, "smoke")])
        except SystemExit as stopped:
            code = stopped.code
        finally:
            sys.stdout = kept
        return code, said.getvalue()

    def test_a_good_archive_passes_from_checksum_to_clean_stop(self):
        if packed.level_of(preflight.cpu_flags())[0] is None:
            self.skipTest("this CPU is below x86-64-v3")
        out, name = self.pack("made")
        code, said = self.smoke([os.path.join(out, name)])
        self.assertEqual(code, 0, said)
        self.assertIn("matches SHA256SUMS", said)
        self.assertIn("stopped cleanly at block 0", said)
        self.assertIn("no peer answered", said)
        code, said = self.smoke([os.path.join(out, name), "--need-blocks"])
        self.assertEqual(code, 1)

    def test_an_archive_that_is_not_the_one_listed_fails(self):
        out, name = self.pack("made")
        launch.write(os.path.join(out, "SHA256SUMS"), "%s  %s\n" % ("0" * 64, name))
        code, said = self.smoke([os.path.join(out, name)])
        self.assertEqual(code, 1)
        self.assertIn("is not the file SHA256SUMS names", said)

    def test_a_node_that_writes_no_genesis_state_fails(self):
        if packed.level_of(preflight.cpu_flags())[0] is None:
            self.skipTest("this CPU is below x86-64-v3")
        for level in self.fakes:
            launch.write(self.fakes[level], FAKE_NODE % ("2.17", level + " --mute"))
        out, name = self.pack("made")
        code, said = self.smoke([os.path.join(out, name)])
        self.assertEqual(code, 1)
        self.assertIn("did not write the genesis state", said)


class Choice(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(dir=os.environ.get("SW_TEST_DIR"))
        self.addCleanup(shutil.rmtree, self.directory)
        os.makedirs(os.path.join(self.directory, "bin"))
        self.release = {"commit": "abc", "glibc": "2.35", "binaries": {}}
        for level in packed.LEVELS:
            path = os.path.join(self.directory, "bin", "node-" + level)
            launch.write(path, "")
            os.chmod(path, 0o755)
            self.release["binaries"][level] = {"path": "bin/node-" + level, "glibc": "2.35"}

    def choose(self, flags, libc=(2, 39), release=None):
        return packed.choose(self.directory, release or self.release, flags, libc)

    def test_each_wider_build_needs_every_one_of_its_features(self):
        self.assertEqual(self.choose(WIDEST)["level"], "x86-64-v4-wide")
        self.assertEqual(self.choose(WHOLE_V4)["level"], "x86-64-v4")
        for flag in packed.WIDE_FLAGS:
            chosen = self.choose(WIDEST - {flag})
            self.assertEqual(chosen["level"], "x86-64-v4", flag)
            self.assertIn(flag, chosen["why"])
        for flag in packed.V4_FLAGS:
            chosen = self.choose(WIDEST - {flag})
            self.assertEqual(chosen["level"], "x86-64-v3", flag)
            self.assertTrue(chosen["path"].endswith("bin/node-x86-64-v3"))
            self.assertIn(flag, chosen["why"])

    def test_the_flags_asked_of_the_cpu_are_the_ones_each_build_is_compiled_with(self):
        self.assertEqual([packed.RUSTC[level][0] for level in packed.LEVELS], ["x86-64-v3", "x86-64-v4", "x86-64-v4"])
        compiled = sorted(packed.RUSTC["x86-64-v4-wide"][1].split("=")[1].replace("+", "").split(","))
        asked = sorted(flag.replace("_ni", "").replace("avx512_", "avx512") for flag in packed.WIDE_FLAGS)
        self.assertEqual(compiled, sorted(asked + ["aes"]))
        self.assertEqual({packed.RUSTC[level][1] for level in ("x86-64-v3", "x86-64-v4")}, {"-C target-feature=+aes"})

    def test_each_build_is_run_only_where_the_cpu_has_all_that_rustc_compiles_in(self):
        kernel_names = {"lzcnt": "abm", "cmpxchg16b": "cx16", "sse3": "pni", "sse4.1": "sse4_1", "sse4.2": "sse4_2", "avx512vbmi2": "avx512_vbmi2", "sha": "sha_ni"}
        asked = set()
        for level, flags in packed.LADDER:
            asked |= set(flags)
            cpu, extra = packed.RUSTC[level]
            try:
                done = subprocess.run(["rustc", "--print", "cfg", "-C", "target-cpu=" + cpu] + extra.split(), env=preflight.toolchain_env(), capture_output=True, text=True)
            except OSError:
                self.skipTest("no rustc here")
            compiled = set(re.findall(r'target_feature="([^"]+)"', done.stdout)) - {"fxsr", "sse", "sse2"}
            self.assertTrue(compiled, done.stderr)
            self.assertEqual({kernel_names.get(name, name) for name in compiled}, asked - {"lahf_lm"}, level)

    def test_below_v3_is_refused_in_one_sentence_that_names_what_is_missing(self):
        for flag in packed.V3_FLAGS:
            refusal = self.choose(WHOLE_V4 - {flag})["refusal"]
            self.assertIn(flag, refusal)
            self.assertIn("x86-64-v3", refusal)
            self.assertNotIn("\n", refusal)
            self.assertEqual(refusal.count(". "), 0)

    def test_an_older_glibc_is_refused_with_both_versions(self):
        refusal = self.choose(WHOLE_V4, libc=(2, 31))["refusal"]
        self.assertIn("glibc 2.31", refusal)
        self.assertIn("2.35 or newer", refusal)
        self.assertEqual(self.choose(WHOLE_V4, libc=(2, 35))["level"], "x86-64-v4")
        self.assertIn("refusal", self.choose(WHOLE_V4, libc=(2, 9)))
        self.assertIn("does not use glibc", self.choose(WHOLE_V4, libc=None)["refusal"])

    def test_a_release_with_one_binary_runs_it_on_any_v3_cpu(self):
        only = dict(self.release, binaries={"x86-64-v3": self.release["binaries"]["x86-64-v3"]})
        chosen = self.choose(WHOLE_V4, release=only)
        self.assertEqual(chosen["level"], "x86-64-v3")
        self.assertIn("no x86-64-v4 build", chosen["why"])
        without = dict(self.release, binaries={"x86-64-v4": self.release["binaries"]["x86-64-v4"]})
        self.assertEqual(self.choose(WIDEST, release=without)["level"], "x86-64-v4")
        self.assertIn("refusal", self.choose(WHOLE_V4 - {"avx512f"}, release=without))

    def test_a_missing_binary_is_said_not_run(self):
        os.unlink(os.path.join(self.directory, "bin", "node-x86-64-v4"))
        self.assertIn("unpack the release again", self.choose(WHOLE_V4)["refusal"])

    def test_only_a_tree_with_a_manifest_is_a_packed_release(self):
        self.assertIsNone(packed.manifest(self.directory))
        launch.write(os.path.join(self.directory, "bin", "release.json"), "{not json")
        self.assertIsNone(packed.manifest(self.directory))
        launch.write(os.path.join(self.directory, "bin", "release.json"), json.dumps(self.release))
        self.assertEqual(packed.manifest(self.directory)["commit"], "abc")
        self.assertFalse(packed.has_sources(self.directory))
        self.assertTrue(packed.has_sources(pack.root))

    def test_the_preflight_names_the_binary_and_leaves_rust_out_of_a_packed_tree(self):
        chosen = self.choose(WHOLE_V4)
        lines = {name: (level, text) for level, name, text in preflight.preflight(self.directory, "base-sepolia", launch.machine(), chosen)}
        self.assertNotIn("rust", lines)
        self.assertEqual(lines["binary"][0], preflight.OK)
        self.assertIn("packed x86-64-v4 build of commit abc", lines["binary"][1])
        self.assertIn("2.39 here, the binary needs 2.35", lines["glibc"][1])
        refused = preflight.preflight(self.directory, "base-sepolia", launch.machine(), self.choose(WHOLE_V4, libc=(2, 31)))
        lines = {name: (level, text) for level, name, text in refused}
        self.assertEqual(lines["binary"][0], preflight.FAIL)
        self.assertIn("glibc 2.31", lines["binary"][1])
        self.assertNotIn("rust", lines)


if __name__ == "__main__":
    unittest.main()
