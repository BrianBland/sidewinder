import argparse
import concurrent.futures
import os
import re
import shutil
import signal
import subprocess
import sys
import time

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, "..", "node"))
sys.dont_write_bytecode = True
import run as node

WORK = os.environ.get("SW_SIEGE_BUILD", "/tmp/sw-siege-build")
DATA = os.environ.get("SW_SIEGE_DIR", "/var/tmp/sw-siege")
OURS = ["builder", "chainspec", "clnet", "derive", "elnet", "evm", "executor", "genesis", "hex", "keccak", "native", "node", "payload", "rlp", "secp256k1", "trie", "types", "u256"]
BLOCKS = 1200
LONG = 12000
KILLED = 4000


def manifest(name, kind, path, deps):
    directory = os.path.join(WORK, name)
    os.makedirs(directory, exist_ok=True)
    lines = ["[package]", f'name = "{name}"', 'version = "0.0.0"', 'edition = "2024"', "", kind, f'name = "{name}"', f'path = "{path}"', "", "[dependencies]"]
    lines += [f'{dep} = {{ path = "../{dep}" }}' for dep in deps]
    lines += ["", "[lints.rust]", 'unexpected_cfgs = "allow"']
    open(os.path.join(directory, "Cargo.toml"), "w").write("\n".join(lines) + "\n")


def build():
    names = node.closure(node.DIRECT + OURS)
    for name in names:
        manifest(name, "[lib]", os.path.join(node.crates_dir, name, "src", "lib.rs"), node.deps_of(name))
    manifest("siege_driver", "[[bin]]", os.path.join(here, "driver.rs"), OURS)
    manifest("node_driver", "[[bin]]", os.path.join(here, "..", "node", "driver.rs"), node.DIRECT)
    members = ", ".join(f'"{name}"' for name in names + ["siege_driver", "node_driver"])
    profile = '[profile.release]\nopt-level = 2\noverflow-checks = true\ndebug = 1\npanic = "abort"\n'
    open(os.path.join(WORK, "Cargo.toml"), "w").write(f'[workspace]\nresolver = "2"\nmembers = [{members}]\n\n{profile}')
    env = dict(os.environ, RUSTFLAGS="-C target-cpu=native -A warnings")
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    if subprocess.run(["cargo", "build", "-q", "--release", "-p", "siege_driver", "-p", "node_driver"], cwd=WORK, env=env).returncode != 0:
        sys.exit("siege: build failed")
    release = os.path.join(WORK, "target", "release")
    return os.path.join(release, "siege_driver"), os.path.join(release, "node_driver")


class Siege:
    def __init__(self, name, tools, options):
        self.siege, self.driver = tools
        self.options = options
        self.name = name
        self.dir = os.path.join(DATA, name)
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir)
        self.children = []
        self.logs = 0
        self.peak = 0
        self.note = ""
        self.genesis = os.path.join(self.dir, "genesis.json")

    def path(self, name):
        return os.path.join(self.dir, name)

    def chain(self, name, blocks, **spec):
        if not os.path.exists(self.genesis):
            subprocess.run([self.siege, "genesis", "--out", self.genesis, "--timestamp", str(int(time.time()) - spec.pop("age", blocks))], check=True)
        spec.pop("age", None)
        command = [self.siege, "make", "--genesis", self.genesis, "--out", self.path(name), "--blocks", str(blocks)]
        for key, value in spec.items():
            command += ["--" + key.replace("_", "-"), str(value)]
        out = subprocess.run(command, check=True, capture_output=True, text=True).stdout.split()
        return self.path(name), out[1]

    def serve(self, peers=(), voices=()):
        command = [self.siege, "serve", "--genesis", self.genesis]
        for peer in peers:
            command += ["--peer", peer]
        for voice in voices:
            command += ["--voice", voice]
        self.logs += 1
        log = open(self.path("serve%d.log" % self.logs), "w+")
        child = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        self.children.append(child)
        self.wait_for(log.name, "SERVING", 60)
        text = open(log.name).read()
        return re.findall(r"^ENODE (\S+)", text, re.M), re.findall(r"^VOICE (\S+)", text, re.M), re.findall(r"^SIGNER (\S+)", text, re.M)[0], child

    def node(self, enodes, voices=(), signer=None, seconds=60, extra=(), env=None, datadir="data", prefix=()):
        self.logs += 1
        log = open(self.path("node%d.log" % self.logs), "w+")
        command = list(prefix) + self.command(enodes, seconds, datadir) + self.listening(voices, signer)
        child = subprocess.Popen(command + list(extra), stdout=log, stderr=subprocess.STDOUT, env=dict(os.environ, **(env or {})))
        self.children.append(child)
        return child, log.name

    def command(self, enodes, seconds, datadir):
        command = [self.driver, "--genesis", self.genesis, "--datadir", self.path(datadir), "--block-time", "1", "--pool-mb", "384", "--arena-mb", "256",
                                  "--count", "100000000", "--duration-ms", str(seconds * 1000), "--persist-every", "64", "--checkpoint-pages", "64",
                                  "--root-memo-leaves", "65536", "--value-mb", "16", "--first-word-s", "1"]
        for enode in enodes:
            command += ["--peer", enode]
        return command

    def listening(self, voices, signer):
        command = []
        if voices:
            command += ["--follow", "--first-word-s", "3", "--unsafe-signer", signer]
        for voice in voices:
            command += ["--cl-peer", voice]
        return command

    def wait_for(self, path, pattern, seconds):
        until = time.time() + seconds
        while time.time() < until:
            found = re.search(pattern, open(path).read(), re.M)
            if found:
                return found
            time.sleep(0.1)
        return None

    def close(self):
        for child in self.children:
            if child.poll() is None:
                child.kill()
            _, _, usage = os.wait4(child.pid, 0) if child.returncode is None else (0, 0, None)
            if usage:
                child.returncode = 0
                self.peak = max(self.peak, usage.ru_maxrss // 1024)


def block_line(number):
    return r"^E\t%d\t.*\tok$" % number


def expect(condition, text):
    if not condition:
        raise AssertionError(text)


def reaches(siege, child, log, number, seconds):
    found = siege.wait_for(log, block_line(number), seconds)
    tail = "\n".join(open(log).read().splitlines()[-12:])
    expect(found, "block %d was not verified within %d s, exit %s\n%s" % (number, seconds, child.poll(), tail[-3000:]))


def stands_at(siege, child, log, number, digest, seconds):
    found = siege.wait_for(log, r"^P\t.*\thead=%d\thash=%s\t" % (number, digest), seconds)
    tail = "\n".join(open(log).read().splitlines()[-12:])
    expect(found, "the node was not at %d %s within %d s, exit %s\n%s" % (number, digest, seconds, child.poll(), tail[-3000:]))


def head_is(log, number, digest):
    text = open(log).read()
    expect(re.search(r"^F\thead\t%d\t%s$" % (number, digest), text, re.M), "the node did not stop at %d %s:\n%s" % (number, digest, "\n".join(text.splitlines()[-25:])))


def plain(siege):
    chain, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (chain, BLOCKS, BLOCKS)])
    child, log = siege.node(enodes)
    reaches(siege, child, log, BLOCKS, 60)
    child.wait(30)
    head_is(log, BLOCKS, digest)


def follows(siege):
    chain, digest = siege.chain("honest", BLOCKS)
    enodes, voices, signer, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (chain, BLOCKS, BLOCKS - 40)], ["127.1.0.1,%s,%d,50" % (chain, BLOCKS - 40)])
    child, log = siege.node(enodes, voices, signer)
    reaches(siege, child, log, BLOCKS, 60)


def follows_with_clock_off(siege, seconds, side):
    chain, digest = siege.chain("honest", BLOCKS, age=BLOCKS + seconds)
    enodes, voices, signer, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (chain, BLOCKS, BLOCKS - 40)], ["127.1.0.1,%s,%d,50" % (chain, BLOCKS - 40)])
    child, log = siege.node(enodes, voices, signer)
    stands_at(siege, child, log, BLOCKS, digest, 60)
    warnings = re.findall(r"^E\tclock\t.*? is (\d+) s (\S+) .*", open(log).read(), re.M)
    expect(len(warnings) == 1 and warnings[0][1] == side and abs(int(warnings[0][0]) - abs(seconds)) < 120, "the node did not say once that its clock is off: %s" % warnings)


def clock_two_hours_fast(siege):
    follows_with_clock_off(siege, 7200, "behind")


def clock_two_hours_slow(siege):
    follows_with_clock_off(siege, -7200, "ahead")


def orphans_replayed(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    orphans, _ = siege.chain("orphans", BLOCKS - 30, fork_at=BLOCKS - 70)
    enodes, voices, signer, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS), "127.2.0.1,%s,%d,%d" % (orphans, BLOCKS - 30, BLOCKS - 30)],
                                            ["127.1.0.1,%s,%d,200" % (honest, BLOCKS - 80), "127.2.0.1,%s,%d,100" % (orphans, BLOCKS - 70)])
    child, log = siege.node(enodes, voices, signer, seconds=90)
    stands_at(siege, child, log, BLOCKS, digest, 80)


def refused(siege, kind, listening):
    honest, digest = siege.chain("honest", BLOCKS)
    evil, _ = siege.chain("evil", BLOCKS, spoil="%s@500" % kind)
    peers = ["127.2.0.1,%s,%d,%d" % (evil, BLOCKS, BLOCKS), "127.1.0.1,%s,%d,%d,late4000" % (honest, BLOCKS, BLOCKS)]
    voices = ["127.1.0.1,%s,%d,50" % (honest, BLOCKS - 20)] if listening else []
    enodes, voices, signer, _ = siege.serve(peers, voices)
    child, log = siege.node(enodes, voices, signer, seconds=90)
    reaches(siege, child, log, BLOCKS, 80)
    if not listening:
        child.wait(30)
        head_is(log, BLOCKS, digest)


def wrong_root(siege):
    refused(siege, "root", False)


def wrong_withdrawals(siege):
    refused(siege, "withdrawals", False)


def wrong_gas(siege):
    refused(siege, "gas", False)


def wrong_limit(siege):
    refused(siege, "limit", False)


def wrong_time(siege):
    refused(siege, "time", False)


def wrong_root_while_following(siege):
    refused(siege, "root", True)


def invented(siege, blocks, fork_at, extra):
    honest, digest = siege.chain("honest", blocks)
    evil, _ = siege.chain("evil", blocks, fork_at=fork_at)
    peers = ["127.2.0.1,%s,%d,%d" % (evil, blocks, blocks), "127.1.0.1,%s,%d,%d,late4000" % (honest, blocks, blocks)]
    enodes, voices, signer, _ = siege.serve(peers, ["127.1.0.1,%s,%d,50" % (honest, blocks - 40)])
    child, log = siege.node(enodes, voices, signer, seconds=150, extra=extra)
    stands_at(siege, child, log, blocks, digest, 140)


def invented_short(siege):
    invented(siege, BLOCKS, 300, [])


def invented_long(siege):
    invented(siege, LONG, 300, ["--undo-blocks", "2000"])


def invented_until_signed(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    evil, worse = siege.chain("evil", BLOCKS, fork_at=300)
    peers = ["127.%d.0.1,%s,%d,%d" % (part, blocks, BLOCKS, BLOCKS) for part, blocks in ((2, evil), (3, evil), (1, honest))]
    enodes, voices, signer, _ = siege.serve(peers, ["127.1.0.1,%s,%d,50,%s" % (honest, BLOCKS - 40, siege.path("cue"))])
    child, log = siege.node(enodes, voices, signer, seconds=90)
    stands_at(siege, child, log, BLOCKS, worse, 60)
    open(siege.path("cue"), "w").close()
    expect(siege.wait_for(log, r"^R\trival\tfrom\t\d+\tto\t299\t", 20), "the node kept the invented chain")
    stands_at(siege, child, log, BLOCKS, digest, 40)


def invented_until_outvoted(siege):
    honest, digest = siege.chain("honest", BLOCKS + 30)
    evil, worse = siege.chain("evil", BLOCKS, fork_at=300)
    peers = ["127.2.0.1,%s,%d,%d" % (evil, BLOCKS, BLOCKS)] + ["127.%d.0.1,%s,%d,%d,late5000" % (part, honest, BLOCKS + 30, BLOCKS + 30) for part in (1, 3, 4)]
    enodes, voices, signer, _ = siege.serve(peers, ["127.1.0.1,%s,%d,50,%s" % (honest, BLOCKS - 40, siege.path("never"))])
    child, log = siege.node(enodes[:1], voices, signer, seconds=90)
    stands_at(siege, child, log, BLOCKS, worse, 45)
    child.kill()
    child.wait()
    child, log = siege.node(enodes, voices, signer, seconds=90)
    stands_at(siege, child, log, BLOCKS + 30, digest, 60)


def invented_beyond_undo(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    evil, worse = siege.chain("evil", BLOCKS, fork_at=300)
    peers = ["127.%d.0.1,%s,%d,%d" % (part, blocks, BLOCKS, BLOCKS) for part, blocks in ((2, evil), (3, evil), (4, evil), (1, honest))]
    enodes, voices, signer, _ = siege.serve(peers, ["127.1.0.1,%s,%d,500,%s" % (honest, BLOCKS - 40, siege.path("cue"))])
    child, log = siege.node(enodes, voices, signer, seconds=90, extra=["--undo-blocks", "100"])
    stands_at(siege, child, log, BLOCKS, worse, 60)
    open(siege.path("cue"), "w").close()
    expect(siege.wait_for(log, "the signed chain left ours", 40), "the node did not say that it cannot get back")
    expect(child.wait(10) == 1, "the node did not stop with an error")


def asked_to_stop(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, voices, signer, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)], ["127.1.0.1,%s,%d,50" % (honest, BLOCKS - 20)])
    child, log = siege.node(enodes, voices, signer, seconds=80)
    stands_at(siege, child, log, BLOCKS, digest, 60)
    child.terminate()
    expect(child.wait(20) == 0, "the node did not stop in order")
    head_is(log, BLOCKS, digest)
    child, log = siege.node(enodes, voices, signer, seconds=80)
    opened = siege.wait_for(log, r"^I\tcoil\thead\t(\d+)\t.*unwound\t(\d+)", 40)
    expect(opened and opened.groups() == (str(BLOCKS), "0"), "the next start did not go on at the last block")


def tall_claim(siege, claim):
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.2.0.1,%s,%d,%d" % (honest, 0, claim), "127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)])
    child, log = siege.node(enodes, seconds=90)
    reaches(siege, child, log, BLOCKS, 80)


def claims_too_much(siege):
    tall_claim(siege, 10 ** 12)


def claims_the_impossible(siege):
    tall_claim(siege, 2 ** 64 - 2)


CASES = [plain, follows, clock_two_hours_fast, clock_two_hours_slow, orphans_replayed, wrong_root, wrong_withdrawals, wrong_gas, wrong_limit, wrong_time, wrong_root_while_following, invented_short, invented_long, invented_until_signed, invented_until_outvoted, invented_beyond_undo, claims_too_much, claims_the_impossible, asked_to_stop]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("cases", nargs="*")
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--jobs", type=int, default=4)
    options = parser.parse_args()
    tools = build()
    if options.build_only:
        return
    failed = []

    def run(case):
        siege = Siege(case.__name__, tools, options)
        began = time.time()
        try:
            case(siege)
            siege.close()
            print("ok     %-28s %5.1f s  %5d MB  %s" % (case.__name__, time.time() - began, siege.peak, siege.note), flush=True)
        except (AssertionError, subprocess.SubprocessError) as error:
            failed.append(case.__name__)
            print("FAILED %-28s %5.1f s\n%s" % (case.__name__, time.time() - began, error), flush=True)
        finally:
            siege.close()
            if not options.keep and case.__name__ not in failed:
                shutil.rmtree(siege.dir, ignore_errors=True)
    wanted = [case for case in CASES if not options.cases or case.__name__ in options.cases]
    with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
        list(pool.map(run, wanted))
    if failed:
        sys.exit("siege: failed " + " ".join(failed))
    print("siege: every case passed")


if __name__ == "__main__":
    main()
