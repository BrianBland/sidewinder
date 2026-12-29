import argparse
import concurrent.futures
import json
import os
import random
import re
import resource
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import clauses

here = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(here, "..", "node"), os.path.join(here, "..", "engine")]
sys.dont_write_bytecode = True
import drive
import run as node
from engine_test import SECRET, l1_info
from serve_verify import keccak256, rlp, rlp_decode

WORK = os.environ.get("SW_SIEGE_BUILD", "/tmp/sw-siege-build")
DATA = os.environ.get("SW_SIEGE_DIR", "/var/tmp/sw-siege")
OURS = ["builder", "chainspec", "clnet", "derive", "elnet", "evm", "executor", "genesis", "hex", "keccak", "native", "node", "payload", "rlp", "secp256k1", "trie", "types", "u256"]
BLOCKS = 1200
LONG = 12000
KILLED = 4000
ABORTED = 128 + signal.SIGABRT
ALL_BLOCKS = {"fromBlock": "0x0", "toBlock": "latest"}
NEVER_ENDS = "0x5b5f56"
CREATES_ITSELF = "0x38805f5f395f5ff000"
CREATES_ITSELF_WIDE = "0x5f6203d0905238805f5f395f5ff000"
WHO = "0x" + "11" * 20
COUNTER = "0x" + "c0" * 20
TELLS_THE_BLOCK = "0x435f5242602052486040524360019003406060526080" + "5ff3"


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
        manifest(name, "[lib]", clauses.root(name, WORK, node.crates_dir), node.deps_of(name))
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


def http_post(body, length=None):
    return b"POST / HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (length or len(body)) + body


def ask(port, calls, seconds=20):
    body = json.dumps([{"jsonrpc": "2.0", "id": at, "method": method, "params": params} for at, (method, params) in enumerate(calls)]).encode()
    with socket.create_connection(("127.0.0.1", port), seconds) as link:
        link.settimeout(seconds)
        link.sendall(http_post(body))
        data = b""
        while b"\r\n\r\n" not in data:
            got = link.recv(65536)
            if not got:
                raise ConnectionError("closed")
            data += got
        head, data = data.split(b"\r\n\r\n", 1)
        want = int(re.search(rb"content-length: *(\d+)", head, re.I).group(1))
        while len(data) < want:
            got = link.recv(65536)
            if not got:
                raise ConnectionError("closed")
            data += got
    return json.loads(data)


class Askers:
    KINDS = ["reads", "calls", "spoils"]

    def __init__(self):
        self.log, self.over = None, threading.Event()
        self.answers = {kind: 0 for kind in self.KINDS}
        self.silent, self.wrong = 0, []
        self.threads = [threading.Thread(target=self.run, args=(kind,), daemon=True) for kind in self.KINDS]
        for thread in self.threads:
            thread.start()

    def port(self):
        found = re.findall(r"^I\trpc\tlistening\t[\d.]+:(\d+)$", open(self.log, errors="replace").read(), re.M) if self.log else []
        return int(found[-1]) if found else 0

    def run(self, kind):
        dice, port = random.Random(kind), 0
        while not self.over.wait(0.05 if port else 0.1):
            try:
                port = port or self.port()
                if port:
                    getattr(self, kind)(port, dice)
                    self.answers[kind] += 1
            except TimeoutError:
                self.silent += 1
            except (KeyError, TypeError) as error:
                self.wrong.append("%s: %r" % (kind, error))
            except (OSError, AttributeError):
                port = 0

    def judge(self, answers):
        for answer in answers if isinstance(answers, list) else [answers]:
            code = answer.get("error", {}).get("code", 0)
            if code not in (0, 3, 4444, -32000, -32001, -32005):
                self.wrong.append(json.dumps(answer)[:300])
        return answers

    def reads(self, port, dice):
        latest = self.judge(ask(port, [("eth_blockNumber", []), ("eth_getBlockByNumber", ["latest", False]), ("eth_syncing", []), ("eth_getBalance", [WHO, "latest"]), ("eth_feeHistory", ["0x10", "latest", []])]))
        number = int(latest[0].get("result", "0x0"), 16)
        some = hex(dice.randrange(number + 1))
        self.judge(ask(port, [("eth_getBlockByNumber", [some, True]), ("eth_getBlockReceipts", [some]), ("eth_getLogs", [ALL_BLOCKS])]))

    def calls(self, port, dice):
        code = dice.choice([NEVER_ENDS, CREATES_ITSELF, CREATES_ITSELF_WIDE])
        self.judge(ask(port, [("eth_call", [{"from": WHO, "data": code}, "latest"]), ("eth_estimateGas", [{"from": WHO, "data": code}, "latest"])] * 3))

    def spoils(self, port, dice):
        links = [socket.create_connection(("127.0.0.1", port), 5) for _ in range(dice.choice([1, 5, 40]))]
        for link in links:
            link.settimeout(5)
            word = dice.choice([b"", b"POST / HT", b"\x00\xff" * 300, http_post(b"[" * 100000), http_post(b"{}" * 1000, 4 << 20), http_post(b'{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{"fromBlock":"0x0"}]}')])
            try:
                link.sendall(word)
            except OSError:
                pass
        time.sleep(dice.choice([0, 0.3]))
        for link in links:
            link.close()

    def close(self):
        self.over.set()
        for thread in self.threads:
            thread.join(60)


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
        self.marks = []
        self.peak = 0
        self.note = ""
        self.genesis = os.path.join(self.dir, "genesis.json")
        self.askers = Askers() if options.rpc else None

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

    def node(self, enodes, voices=(), signer=None, seconds=1800, extra=(), env=None, datadir="data", prefix=()):
        self.logs += 1
        log = open(self.path("node%d.log" % self.logs), "w+")
        command = list(prefix) + self.command(enodes, seconds, datadir) + self.listening(voices, signer)
        if self.askers:
            self.askers.log = log.name
        child = subprocess.Popen(command + list(extra), stdout=log, stderr=subprocess.STDOUT, env=dict(os.environ, **(env or {})))
        self.children.append(child)
        return child, log.name

    def command(self, enodes, seconds, datadir):
        command = [self.driver, "--genesis", self.genesis, "--datadir", self.path(datadir), "--block-time", "1", "--pool-mb", "384", "--arena-mb", "256",
                                  "--count", "100000000", "--duration-ms", str(seconds * 1000), "--persist-every", "64", "--persist-seconds", "0", "--checkpoint-pages", "64",
                                  "--root-memo-mb", "24", "--value-mb", "16", "--first-word-s", "1"]
        if self.askers:
            command += RPC
        for enode in enodes:
            command += ["--peer", enode]
        return command + self.marks

    def listening(self, voices, signer):
        command = []
        if voices:
            command += ["--follow", "--first-word-s", "3", "--unsafe-signer", signer]
        for voice in voices:
            command += ["--cl-peer", voice]
        return command

    def progress(self, path, done, seconds):
        until, blocks = time.time() + seconds, 0
        while True:
            text = open(path, errors="replace").read()
            result = done(text)
            if result is not None or time.time() > until:
                return result
            if text.count("\tok\n") > blocks:
                until, blocks = time.time() + seconds, text.count("\tok\n")
            time.sleep(0.1)

    def wait_for(self, path, pattern, seconds):
        return self.progress(path, lambda text: re.search(pattern, text, re.M), seconds)

    def exit_of(self, child, path, seconds):
        code = self.progress(path, lambda text: child.poll(), seconds)
        expect(code is not None, "the node neither ended nor went on for %d s\n%s" % (seconds, open(path, errors="replace").read()[-1500:]))
        return code

    def judge(self):
        if self.askers:
            self.askers.close()
            expect(not self.askers.wrong, "wrong answers: " + "\n".join(self.askers.wrong[:5]))
            self.note += " asked " + "/".join(str(self.askers.answers[kind]) for kind in Askers.KINDS) + (" %d unanswered" % self.askers.silent if self.askers.silent else "")

    def close(self):
        if self.askers:
            self.askers.over.set()
        for child in self.children:
            if child.poll() is None:
                child.kill()
            _, _, usage = os.wait4(child.pid, 0) if child.returncode is None else (0, 0, None)
            if usage:
                child.returncode = 0
                self.peak = max(self.peak, usage.ru_maxrss // 1024)


RPC = ["--rpc-listen", "127.0.0.1:0", "--rpc-workers", "2", "--rpc-history-mb", "64", "--rpc-idle-timeout", "2", "--proof-history-gb", "1"]


def block_line(number):
    return r"^E\t%d\t.*\tok$" % number


def expect(condition, text):
    if not condition:
        raise AssertionError(text)


def reaches(siege, child, log, number, seconds):
    found = siege.wait_for(log, block_line(number) + r"|^I\tcoil\thead\t%d\t" % number, seconds)
    tail = "\n".join(open(log).read().splitlines()[-12:])
    expect(found, "block %d was not verified and nothing moved for %d s, exit %s\n%s" % (number, seconds, child.poll(), tail[-3000:]))


def stands_at(siege, child, log, number, digest, seconds):
    found = siege.wait_for(log, r"^P\t.*\thead=%d\thash=%s\t" % (number, digest), seconds)
    tail = "\n".join(open(log).read().splitlines()[-12:])
    expect(found, "the node was not at %d %s and nothing moved for %d s, exit %s\n%s" % (number, digest, seconds, child.poll(), tail[-3000:]))


def head_is(log, number, digest):
    text = open(log).read()
    expect(re.search(r"^F\thead\t%d\t%s$" % (number, digest), text, re.M), "the node did not stop at %d %s:\n%s" % (number, digest, "\n".join(text.splitlines()[-25:])))


def plain(siege):
    chain, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (chain, BLOCKS, BLOCKS)])
    child, log = siege.node(enodes)
    reaches(siege, child, log, BLOCKS, 60)
    siege.exit_of(child, log, 30)
    head_is(log, BLOCKS, digest)
    child, log = siege.node(enodes)
    expect(siege.exit_of(child, log, 30) == 0, "a start with nothing left to do did not end well")
    head_is(log, BLOCKS, digest)


def follows(siege):
    chain, digest = siege.chain("honest", BLOCKS)
    enodes, voices, signer, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (chain, BLOCKS, BLOCKS - 40)], ["127.1.0.1,%s,%d,50" % (chain, BLOCKS - 40)])
    child, log = siege.node(enodes, voices, signer)
    reaches(siege, child, log, BLOCKS, 60)


def asked_while_following(siege):
    chain, digest = siege.chain("honest", BLOCKS)
    enodes, voices, signer, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (chain, BLOCKS, BLOCKS - 40)], ["127.1.0.1,%s,%d,50" % (chain, BLOCKS - 40)])
    askers = Askers()
    child, askers.log = siege.node(enodes, voices, signer, extra=RPC)
    stands_at(siege, child, askers.log, BLOCKS, digest, 60)
    until = time.time() + 30
    while time.time() < until and min(askers.answers.values()) < 5:
        time.sleep(0.1)
    port = askers.port()
    askers.close()
    expect(not askers.wrong and min(askers.answers.values()) >= 5, "answers %s, wrong: %s" % (askers.answers, askers.wrong[:3]))
    number, block, balance = ask(port, [("eth_blockNumber", []), ("eth_getBlockByNumber", ["latest", False]), ("eth_getBalance", [WHO, "latest"])])
    expect(int(number["result"], 16) == BLOCKS and block["result"]["hash"] == digest and "result" in balance, "the head is told wrongly: %s %s" % (number, balance))
    child.terminate()
    expect(siege.exit_of(child, askers.log, 20) == 0, "the node did not stop in order")
    siege.note = "%s, %d unanswered" % (askers.answers, askers.silent)


def rpc_port_taken(siege):
    siege.chain("honest", 5)
    with socket.create_server(("127.0.0.1", 0)) as taken:
        child, log = siege.node([], extra=RPC + ["--rpc-listen", "127.0.0.1:%d" % taken.getsockname()[1]])
        expect(siege.exit_of(child, log, 20) == 1, "the node started")
    clean_stop(log)
    expect("another program uses that port" in open(log).read(), "the reason is not named")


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
    child, log = siege.node(enodes, voices, signer)
    stands_at(siege, child, log, BLOCKS, digest, 80)


def refused(siege, kind, listening):
    honest, digest = siege.chain("honest", BLOCKS)
    evil, _ = siege.chain("evil", BLOCKS, spoil="%s@500" % kind)
    peers = ["127.2.0.1,%s,%d,%d" % (evil, BLOCKS, BLOCKS), "127.1.0.1,%s,%d,%d,late4000" % (honest, BLOCKS, BLOCKS)]
    voices = ["127.1.0.1,%s,%d,50" % (honest, BLOCKS - 20)] if listening else []
    enodes, voices, signer, _ = siege.serve(peers, voices)
    child, log = siege.node(enodes, voices, signer)
    reaches(siege, child, log, BLOCKS, 80)
    if not listening:
        siege.exit_of(child, log, 30)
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
    child, log = siege.node(enodes, voices, signer, extra=extra)
    stands_at(siege, child, log, blocks, digest, 140)


def invented_short(siege):
    invented(siege, BLOCKS, 300, [])


def milestones(siege):
    honest, digest = siege.chain("honest", LONG)
    evil, _ = siege.chain("evil", LONG, fork_at=300)
    marks = [(blocks, siege.chain("part%d" % blocks, blocks)[1]) for blocks in (LONG // 3, 2 * LONG // 3)] + [(LONG, digest)]
    extra = [word for number, hash in marks for word in ("--milestone", "%d:%s" % (number, hash))]
    peers = ["127.%d.0.1,%s,%d,%d" % (part, evil, LONG, LONG) for part in (2, 3, 4)] + ["127.1.0.1,%s,%d,%d,late4000" % (honest, LONG, LONG)]
    enodes, _, _, _ = siege.serve(peers)
    child, log = siege.node(enodes, extra=extra + ["--count", str(LONG // 2)])
    expect(siege.exit_of(child, log, 60) == 0, "the first part did not end well\n" + open(log).read()[-1500:])
    expect(re.search(r"^I\twalked\t\d+\.\.%d\tahead" % marks[1][0], open(log).read(), re.M), "the second stretch was not walked during the first")
    child, log = siege.node(enodes, extra=extra)
    expect(siege.exit_of(child, log, 60) == 0, "the second part did not end well\n" + open(log).read()[-1500:])
    text = open(log).read()
    opened = re.search(r"^I\tcoil\thead\t(\d+)", text, re.M)
    expect(int(opened.group(1)) == LONG // 2, "the first part ended at " + opened.group(1))
    expect("\nI\tvote" not in text and "\nR\t" not in text, "the milestones did not carry the node")
    head_is(log, LONG, digest)


def invented_long(siege):
    invented(siege, LONG, 300, ["--undo-blocks", "2000"])


def invented_until_signed(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    evil, worse = siege.chain("evil", BLOCKS, fork_at=300)
    peers = ["127.%d.0.1,%s,%d,%d" % (part, blocks, BLOCKS, BLOCKS) for part, blocks in ((2, evil), (3, evil), (1, honest))]
    enodes, voices, signer, _ = siege.serve(peers, ["127.1.0.1,%s,%d,50,%s" % (honest, BLOCKS - 40, siege.path("cue"))])
    child, log = siege.node(enodes, voices, signer)
    stands_at(siege, child, log, BLOCKS, worse, 60)
    open(siege.path("cue"), "w").close()
    expect(siege.wait_for(log, r"^R\trival\tfrom\t\d+\tto\t299\t", 20), "the node kept the invented chain")
    stands_at(siege, child, log, BLOCKS, digest, 40)


def invented_until_outvoted(siege):
    honest, digest = siege.chain("honest", BLOCKS + 30)
    evil, worse = siege.chain("evil", BLOCKS, fork_at=300)
    peers = ["127.2.0.1,%s,%d,%d" % (evil, BLOCKS, BLOCKS)] + ["127.%d.0.1,%s,%d,%d,late5000" % (part, honest, BLOCKS + 30, BLOCKS + 30) for part in (1, 3, 4)]
    enodes, voices, signer, _ = siege.serve(peers, ["127.1.0.1,%s,%d,50,%s" % (honest, BLOCKS - 40, siege.path("never"))])
    child, log = siege.node(enodes[:1], voices, signer)
    stands_at(siege, child, log, BLOCKS, worse, 45)
    child.kill()
    child.wait()
    child, log = siege.node(enodes, voices, signer)
    stands_at(siege, child, log, BLOCKS + 30, digest, 60)


def invented_beyond_undo(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    evil, worse = siege.chain("evil", BLOCKS, fork_at=300)
    peers = ["127.%d.0.1,%s,%d,%d" % (part, blocks, BLOCKS, BLOCKS) for part, blocks in ((2, evil), (3, evil), (4, evil), (1, honest))]
    enodes, voices, signer, _ = siege.serve(peers, ["127.1.0.1,%s,%d,500,%s" % (honest, BLOCKS - 40, siege.path("cue"))])
    child, log = siege.node(enodes, voices, signer, extra=["--undo-blocks", "100"])
    stands_at(siege, child, log, BLOCKS, worse, 60)
    open(siege.path("cue"), "w").close()
    expect(siege.wait_for(log, "the signed chain left ours", 40), "the node did not say that it cannot get back")
    expect(siege.exit_of(child, log, 10) == 1, "the node did not stop with an error")


def unsaved_tail(file, size, protected):
    at = 16
    tail = 0
    while at < size:
        file.seek(at)
        header = file.read(40)
        if len(header) < 40 or header[:4] != b"CWAL":
            return 0
        block = int.from_bytes(header[32:40], "little")
        tail = size - at if header[4] == 1 and block > protected else 0
        body = int.from_bytes(header[8:12], "little")
        at += (32 + body + 7) & ~7
    return tail


def tear(siege, dice, protected):
    segments = sorted(name for name in os.listdir(siege.path("data")) if name.startswith("live.wal."))
    path = os.path.join(siege.path("data"), segments[-1])
    size = os.path.getsize(path)
    with open(path, "r+b") as file:
        tail = unsaved_tail(file, size, protected)
        if not tail:
            return "nothing"
        kind = dice.choice(["cut", "garbage", "flip", "zero", "longer"])
        reach = min(tail, dice.randrange(1, 400))
        if kind == "cut":
            file.truncate(size - reach)
        elif kind == "longer":
            file.seek(size)
            file.write(dice.randbytes(reach))
        else:
            file.seek(size - reach)
            old = file.read(reach)
            file.seek(size - reach)
            if kind == "flip":
                at = dice.randrange(reach)
                old = old[:at] + bytes([old[at] ^ 1 << dice.randrange(8)]) + old[at + 1:]
            file.write({"garbage": dice.randbytes(reach), "flip": old, "zero": bytes(reach)}[kind])
    return kind


def clean_stop(log):
    text = open(log, errors="replace").read()
    expect("\nE\tstopped\t" in "\n" + text, "no word on why it stopped:\n" + text[-1500:])
    expect("panicked" not in text, "it panicked:\n" + text[-1500:])


def crash_chain(siege, blocks, strides=False, **spec):
    chain, digest = siege.chain("chain", blocks, **spec)
    if siege.options.strides or strides:
        distant = blocks + 4096
        _, tip = siege.chain("longer", distant, **spec)
        siege.marks = ["--milestone", "%d:%s" % (blocks, digest), "--milestone", "%d:%s" % (distant, tip), "--until", str(blocks), "--stride", "32", "--parallel", "3"]
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (chain, blocks, blocks)])
    return enodes, digest


def stride_stop(siege):
    blocks = KILLED - 3
    enodes, digest = crash_chain(siege, blocks, strides=True)
    child, log = siege.node(enodes, extra=["--graceful", "--stride", "23"])
    reaches(siege, child, log, 65, 60)
    child.terminate()
    expect(siege.exit_of(child, log, 60) == 0, "the node did not stop in order")
    text = open(log).read()
    head = re.search(r"^F\thead\t(\d+)", text, re.M)
    expect(head and 65 <= int(head[1]) < blocks and "I\tstopping" in text, "no graceful stop during backfill")
    if not siege.askers:
        expect(re.search(r"^F\tstrides\tcount=[1-9]", text, re.M), "no strides committed")
    child, log = siege.node(enodes)
    reaches(siege, child, log, blocks, 60)
    expect(siege.exit_of(child, log, 60) == 0, "the node did not finish at --until")
    head_is(log, blocks, digest)
    opened = re.search(r"^I\tcoil\thead\t(\d+)\t.*unwound\t(\d+)", open(log).read(), re.M)
    expect(opened and opened.groups() == (head[1], "0"), "restart lost the graceful stop")


def wrong_credit(siege):
    enodes, _ = crash_chain(siege, BLOCKS, strides=True, spoil="credit@500")
    child, log = siege.node(enodes)
    expect(siege.exit_of(child, log, 60) == 1, "accepted a wrong deposit credit")
    text = open(log).read()
    if not siege.askers:
        retry = re.search(r"^I\tstride_retry\t(\d+)\.\.(\d+)\tSTATE ROOT MISMATCH", text, re.M)
        expect(retry and int(retry[1]) <= 500 < int(retry[2]), "did not retry the stride containing the wrong credit")
    expect(re.search(r"^E\t500\t.*REFUSED.*STATE ROOT MISMATCH", text, re.M), "did not identify the wrong block")
    expect(re.search(r"^F\thead\t499\t", text, re.M), "did not stop at the last good block")


def killed(siege, torn):
    dice = random.Random(siege.options.seed)
    enodes, digest = crash_chain(siege, KILLED)
    lives, tears, last = 0, 0, 0
    until = time.time() + 45
    while time.time() < until:
        child, log = siege.node(enodes)
        opened = siege.wait_for(log, r"^I\tcoil\thead\t(\d+)|^F\thalted", 40)
        expect(opened and opened.group(1), "start %d after a kill failed:\n%s" % (lives, open(log).read()[-1500:]))
        head = int(opened.group(1))
        expect(head >= last, "block %d was saved but the next start is at %d" % (last, head))
        if dice.random() < 0.8:
            siege.wait_for(log, r"\tok$", 10)
        time.sleep(dice.random() * dice.choice([0.05, 0.4, 1.5]))
        child.kill()
        child.wait()
        text = open(log).read()
        expect("REFUSED" not in text and "stopped" not in text, "life %d went wrong:\n%s" % (lives, text[-1500:]))
        saved = re.findall(r"^I\tpersist_done\tblock=(\d+)", text, re.M)
        last = max([head] + [int(block) for block in saved])
        lives += 1
        if torn:
            begun = re.findall(r"^I\tpersist_begin\tblock=(\d+)", text, re.M)
            protected = max([last] + [int(block) for block in begun])
            tears += tear(siege, dice, protected) != "nothing"
        if last >= KILLED - 200:
            break
    child, log = siege.node(enodes)
    reaches(siege, child, log, KILLED, 60)
    siege.exit_of(child, log, 30)
    head_is(log, KILLED, digest)
    siege.note = "%d lives, %d torn tails" % (lives, tears)


def killed_often(siege):
    killed(siege, False)


def killed_with_torn_writes(siege):
    killed(siege, True)


def survives(siege, enodes, digest, attempts):
    stops = 0
    for label, options in attempts:
        shutil.rmtree(siege.path("data"), ignore_errors=True)
        child, log = siege.node(enodes, **options)
        code = siege.exit_of(child, log, 60)
        text = open(log, errors="replace").read()
        if code == 0:
            head_is(log, BLOCKS, digest)
            continue
        else:
            if code != ABORTED or not re.search(r"^memory allocation of \d+ bytes failed$", text, re.M):
                expect(code == 1, "%s: exit %s\n%s" % (label, code, text[-1500:]))
                clean_stop(log)
            stops += 1
        if not os.path.exists(siege.path("data")):
            continue
        child, log = siege.node(enodes)
        reaches(siege, child, log, BLOCKS, 60)
        siege.exit_of(child, log, 30)
        head_is(log, BLOCKS, digest)
    siege.note = "%d faults, %d stops" % (len(attempts), stops)


def faulty(siege, kinds):
    dice = random.Random(siege.options.seed)
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)])
    attempts = []
    for call, error, most in kinds:
        for times in (1, 10 ** 9):
            after = dice.randrange(most)
            label = "%s %s after %d times %d" % (call, error, after, times)
            attempts.append((label, {"prefix": [siege.siege, "fault", "--call", call, "--error", error, "--after", str(after), "--times", str(times), "--"]}))
    survives(siege, enodes, digest, attempts)


def failing_writes(siege):
    faulty(siege, [("write", "ENOSPC", 3000), ("write", "EIO", 40), ("resize", "ENOSPC", 40), ("rename", "EIO", 40)])


def failing_syncs(siege):
    faulty(siege, [("sync", "EIO", 300), ("sync", "EIO", 20), ("ring", "EIO", 100), ("read", "EIO", 3000)])


def failing_opens(siege):
    faulty(siege, [("open", "EMFILE", 400), ("open", "EMFILE", 30), ("thread", "EAGAIN", 10), ("map", "ENOMEM", 100)])


def failing_maps(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)])
    survives(siege, enodes, digest, [("map %d" % after, {"prefix": [siege.siege, "fault", "--call", "map", "--error", "ENOMEM", "--after", str(after), "--times", "1", "--"]}) for after in range(72, 92, 4)])


def power_cuts(siege, points):
    enodes, digest = crash_chain(siege, BLOCKS)
    cuts = lost = 0
    for call, after in points:
        label = "power cut before %s %d" % (call, after)
        shutil.rmtree(siege.path("data"), ignore_errors=True)
        child, log = siege.node(enodes, prefix=[siege.siege, "fault", "--call", call, "--error", "KILL", "--after", str(after), "--power-cut", siege.path("data"), "--"])
        code = siege.exit_of(child, log, 60)
        text = open(log, errors="replace").read()
        expect(code in (0, 137), "%s: exit %s\n%s" % (label, code, text[-1500:]))
        cuts += code == 137
        lost += "\nLOST" in text
        saved = max([0] + [int(block) for block in re.findall(r"^I\tpersist_done\tblock=(\d+)", text, re.M)])
        child, log = siege.node(enodes)
        opened = siege.wait_for(log, r"^I\tcoil\thead\t(\d+)|^E\tstopped", 40)
        expect(opened and opened.group(1) and int(opened.group(1)) >= saved, "%s: block %d was saved, the next start says\n%s\n%s" % (label, saved, text[-800:], open(log).read()[-1500:]))
        reaches(siege, child, log, BLOCKS, 60)
        siege.exit_of(child, log, 30)
        head_is(log, BLOCKS, digest)
    siege.note = "%d cuts, %d with lost bytes" % (cuts, lost)


def power_cut_at_first_start(siege):
    power_cuts(siege, [("sync", after) for after in range(0, 24, 2)] + [("rename", 0), ("rename", 1)] + [("open", after) for after in (12, 18, 24, 30)])


def power_cut_while_running(siege):
    dice = random.Random(siege.options.seed)
    power_cuts(siege, [(call, dice.randrange(low, high)) for call, low, high in [("sync", 24, 60), ("write", 40, 600), ("open", 40, 120), ("rename", 1, 5)] * 4])


def full_disk(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)])
    small = siege.path("small")
    os.makedirs(small)
    log = siege.path("full.log")
    if siege.askers:
        siege.askers.log = log
    script = "mount -t tmpfs -o size=1200M none %s && { head -c %dM /dev/zero > %s/ballast; %s; echo EXIT $?; rm %s/ballast; %s; echo EXIT $?; }"
    stops = 0
    for size in siege.options.sizes:
        command = " ".join(siege.command(enodes, 1800, os.path.join("small", "data")))
        with open(log, "w") as out:
            subprocess.run(["unshare", "-Urm", "sh", "-c", script % (small, 1200 - size, small, command, small, command)], stdout=out, stderr=subprocess.STDOUT, timeout=900)
        text = open(log, errors="replace").read()
        first, second = re.findall(r"^EXIT (\d+)", text, re.M)
        if first != "0":
            stops += 1
            expect(first == "1" and "the disk is full" in text.split("EXIT")[0], "room %d MB: exit %s\n%s" % (size, first, text.split("EXIT")[0][-1500:]))
        expect(second == "0", "room %d MB: no recovery\n%s" % (size, text[-1500:]))
        head_is(log, BLOCKS, digest)
    expect(stops, "the disk never filled up")
    siege.note = "%d sizes, %d stops" % (len(siege.options.sizes), stops)


def few_files(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)])
    survives(siege, enodes, digest, [("%d files" % count, {"prefix": ["prlimit", "--nofile=%d" % count]}) for count in (8, 14, 18, 22, 26, 32)])


def asked_to_stop(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, voices, signer, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)], ["127.1.0.1,%s,%d,50" % (honest, BLOCKS - 20)])
    child, log = siege.node(enodes, voices, signer)
    stands_at(siege, child, log, BLOCKS, digest, 60)
    child.terminate()
    expect(siege.exit_of(child, log, 20) == 0, "the node did not stop in order")
    head_is(log, BLOCKS, digest)
    child, log = siege.node(enodes, voices, signer)
    opened = siege.wait_for(log, r"^I\tcoil\thead\t(\d+)\t.*unwound\t(\d+)", 40)
    expect(opened and opened.groups() == (str(BLOCKS), "0"), "the next start did not go on at the last block")


def last_transactions(path):
    with open(path, "rb") as file:
        blocks, at = file.read(), 0
    while at < len(blocks):
        at, parts = at + 40, []
        while len(parts) < 3:
            size = int.from_bytes(blocks[at:at + 4], "little")
            parts.append(blocks[at + 4:at + 4 + size])
            at += 4 + size
    return [rlp(one) if isinstance(one, list) else one for one in rlp_decode(parts[1])[0]]


def builds_after_following(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)])
    child, log = siege.node(enodes)
    reaches(siege, child, log, BLOCKS, 60)
    expect(siege.exit_of(child, log, 30) == 0, "the node did not stop in order")
    raws = last_transactions(honest)
    with open(siege.path("jwt"), "w") as out:
        out.write(SECRET.hex())
    for number in range(BLOCKS + 1, BLOCKS + 4):
        child, log = siege.node([], extra=["--engine-listen", "127.0.0.1:0", "--engine-jwt", siege.path("jwt")])
        found = siege.wait_for(log, r"^I\tengine\tlistening\t[\d.]+:(\d+)$", 40)
        expect(found, "the engine does not listen:\n" + open(log, errors="replace").read()[-1500:])
        engine = drive.Engine(int(found.group(1)), SECRET)
        head = engine.call("eth_getBlockByNumber", ["latest", False])[0]
        expect((head["number"], head["hash"]) == (hex(number - 1), digest), "the builder stands at %s %s" % (head["number"], head["hash"]))
        expect(raws and head["transactions"] == ["0x" + keccak256(raw).hex() for raw in raws], "the last block came back with other transactions: %s" % head["transactions"])
        slot = dict(drive.attributes(dict(head, raw=[l1_info(number)]), True), timestamp=hex(int(head["timestamp"], 16) + 1))
        answer = drive.forkchoice(engine, digest, "0x" + "00" * 32, slot)[0]
        built = engine.call("engine_getPayloadV4", [answer["payloadId"]])[0]["executionPayload"]
        status = engine.call("engine_newPayloadV4", [built, [], slot["parentBeaconBlockRoot"], []])[0]
        expect((status["status"], built["parentHash"]) == ("VALID", digest), "a block of its own on the chain is not good: %s" % status)
        digest, raws = built["blockHash"], [bytes.fromhex(raw[2:]) for raw in built["transactions"]]
        child.terminate()
        expect(siege.exit_of(child, log, 20) == 0, "the builder did not stop in order")


def two_on_one_directory(siege):
    honest, digest = siege.chain("honest", KILLED)
    enodes, _, _, _ = siege.serve(["127.1.0.1,%s,%d,%d" % (honest, KILLED, KILLED)])
    first, log = siege.node(enodes)
    expect(siege.wait_for(log, block_line(50), 40), "the first node did not start")
    first.send_signal(signal.SIGSTOP)
    apart = ["--genesis", "", "--coil", siege.path("data/base"), "--overlay", siege.path("data/live"), "--roots", siege.path("data/roots")]
    for extra in ([], ["--datadir", siege.path("data/../data/")], apart, apart + ["--overlay", siege.path("other"), "--persist", siege.path("data/head")]):
        second, words = siege.node(enodes, extra=extra)
        expect(siege.exit_of(second, words, 20) == 1, "a second node started on the same directory with %s" % extra)
        clean_stop(words)
        expect("another node is using" in open(words).read(), "the refusal does not say why:\n" + open(words).read()[-1500:])
    expect(first.poll() is None, "the first node ended early")
    first.kill()
    first.wait()
    child, log = siege.node(enodes)
    reaches(siege, child, log, KILLED, 60)
    expect(siege.exit_of(child, log, 30) == 0, "the first node did not go on")
    head_is(log, KILLED, digest)


def too_little_memory(siege):
    honest, digest = siege.chain("honest", 5)
    child, log = siege.node([], extra=["--memory-mb", "1000"])
    expect(siege.exit_of(child, log, 20) == 1, "the node started")
    clean_stop(log)
    expect("lower --pool-gb" in open(log).read() or "lower --" in open(log).read(), "no advice")


def tall_claim(siege, claim):
    honest, digest = siege.chain("honest", BLOCKS)
    enodes, _, _, _ = siege.serve(["127.2.0.1,%s,%d,%d" % (honest, 0, claim), "127.1.0.1,%s,%d,%d" % (honest, BLOCKS, BLOCKS)])
    child, log = siege.node(enodes)
    reaches(siege, child, log, BLOCKS, 80)


def claims_too_much(siege):
    tall_claim(siege, 10 ** 12)


def claims_the_impossible(siege):
    tall_claim(siege, 2 ** 64 - 2)


def serving_port(siege, log):
    found = siege.wait_for(log, r"^I\trpc\tlistening\t[\d.]+:(\d+)$", 40)
    expect(found, "the node serves no RPC:\n" + open(log, errors="replace").read()[-1500:])
    return int(found.group(1))


def history_of(port, numbers):
    found = {}
    for number in numbers:
        block, receipts, logs = ask(port, [("eth_getBlockByNumber", [hex(number), True]), ("eth_getBlockReceipts", [hex(number)]), ("eth_getLogs", [{"fromBlock": hex(number), "toBlock": hex(number)}])])
        if block.get("result"):
            hash = block["result"]["hash"]
            again, *deals = ask(port, [("eth_getBlockByHash", [hash, True])] + [(method, [tx["hash"]]) for tx in block["result"]["transactions"][:3] for method in ("eth_getTransactionByHash", "eth_getTransactionReceipt")])
            expect(again == dict(block, id=0) and all(deal.get("result") for deal in deals), "block %d is only half there" % number)
            found[number] = [block["result"], receipts["result"], logs["result"]]
        else:
            expect(block.get("error", {}).get("code") == 4444 or "result" in block, "block %d: %s" % (number, block))
    return found


FEW_IN_MEMORY = RPC + ["--rpc-history", "16", "--state-flush-blocks", "24"]
ACCOUNTS = ["0x" + "11" * 19 + "%02x" % index for index in range(8)]
STATE = [("eth_getBalance", [account]) for account in ACCOUNTS] + [("eth_getStorageAt", [COUNTER, "0x0"]), ("eth_getStorageAt", [COUNTER, "0x5"]), ("eth_getCode", [COUNTER]), ("eth_call", [{"data": TELLS_THE_BLOCK}]), ("eth_estimateGas", [{"from": ACCOUNTS[0], "to": COUNTER}])]
RUNS = 2
PROOFS = [("eth_getProof", proof) for proof in ([ACCOUNTS[0], []], [WHO, ["0x1"]], [COUNTER, ["0x0", "0x5", "0x77"]])]


def state_of(port, numbers):
    found = {}
    for number in numbers:
        answers = ask(port, [(method, params + [hex(number)]) for method, params in STATE])
        results = [answer.get("result") for answer in answers]
        for at, answer in enumerate(answers):
            allowed = (4444, -32001) if at < len(STATE) - RUNS else (4444, -32001, -32000)
            expect("result" in answer or answer["error"]["code"] in allowed, "state at %d: %s" % (number, answers))
        reads = results[:-RUNS]
        expect(all(reads) or not any(results), "state at %d is only half there: %s" % (number, answers))
        if all(reads):
            found[number] = results
    return found


def proofs_of(port, numbers):
    found = {}
    for number in numbers:
        state, *answers = ask(port, [(method, params + [hex(number)]) for method, params in STATE[:1] + PROOFS])
        if "result" in state:
            expect(all("result" in answer for answer in answers), "block %d has its state and not its proofs: %s" % (number, str(answers)[:600]))
            found[number] = [answer["result"] for answer in answers]
        else:
            expect(state["error"]["code"] in (4444, -32001), "state at %d: %s" % (number, state))
    return found


def proofs_now(port):
    first, *answers, last = ask(port, [("eth_blockNumber", [])] + [(method, params + ["latest"]) for method, params in PROOFS] + [("eth_blockNumber", [])])
    results = [answer.get("result") for answer in answers]
    return {int(first["result"], 16): results} if first == dict(last, id=0) and all(results) else {}


def same_state(some, others):
    return all(one == other or None in (one, other) for one, other in zip(some, others, strict=True))


def state_now(port):
    first, *answers, last = ask(port, [("eth_blockNumber", [])] + [(method, params + ["latest"]) for method, params in STATE] + [("eth_blockNumber", [])])
    results = [answer.get("result") for answer in answers]
    return {int(first["result"], 16): results} if first == dict(last, id=0) and all(results) else {}


def history_through_kills(siege):
    dice = random.Random(siege.options.seed)
    enodes, digest = crash_chain(siege, 2 * KILLED)
    seen, compared, lives = {}, 0, 0
    stood, recalled = {}, 0
    proved, proved_again = {}, 0
    until = time.time() + 150
    while time.time() < until and (lives < 6 or compared < 200):
        child, log = siege.node(enodes, extra=FEW_IN_MEMORY + ["--follow", "--state-flush-blocks", "24" if lives % 3 == 2 else "512"])
        port = serving_port(siege, log)
        head = int(siege.wait_for(log, r"^I\tcoil\thead\t(\d+)", 40).group(1))
        kept = history_of(port, dice.sample(sorted(seen), min(60, len(seen))))
        for number, answer in kept.items():
            expect(answer == seen[number], "block %d changed over a restart" % number)
        compared += len(kept)
        for number, answers in state_of(port, dice.sample(sorted(stood), min(60, len(stood)))).items():
            expect(same_state(answers, stood[number]), "state at %d changed over a restart" % number)
            recalled += 1
        for number, answers in proofs_of(port, dice.sample(sorted(proved), min(20, len(proved)))).items():
            expect(answers == proved[number], "a proof at %d changed over a restart" % number)
            proved_again += 1
        if head < 2 * KILLED and dice.random() < 0.8:
            siege.wait_for(log, r"\tok$", 10)
        until_killed = time.time() + dice.random() * dice.choice([0.05, 0.4, 1.5])
        try:
            while time.time() < until_killed:
                stood.update(state_now(port))
                proved.update(proofs_now(port))
            tip = int(ask(port, [("eth_blockNumber", [])])[0]["result"], 16)
            for number, answers in proofs_of(port, dice.sample(range(1, tip + 1), min(5, tip))).items():
                expect(answers == proved.setdefault(number, answers), "a proof at %d changed while the node ran" % number)
            seen.update(history_of(port, dice.sample(range(1, tip + 1), min(60, tip))))
            for number, answers in state_of(port, dice.sample(range(1, tip + 1), min(60, tip))).items():
                expect(same_state(answers, stood.setdefault(number, answers)), "state at %d changed while the node ran" % number)
        except (OSError, AttributeError):
            pass
        child.kill()
        child.wait()
        lives += 1
        if head >= 2 * KILLED - 200 and lives >= 6:
            break
    child, log = siege.node(enodes, extra=FEW_IN_MEMORY + ["--duration-ms", "600000", "--follow"])
    port = serving_port(siege, log)
    for number, answer in history_of(port, sorted(seen)).items():
        expect(answer == seen[number], "block %d changed over a restart" % number)
    reached = siege.progress(log, lambda _: int(ask(port, [("eth_blockNumber", [])])[0]["result"], 16) >= max(stood) or None, 60)
    expect(reached, "the node did not come back to block %d" % max(stood))
    kept = history_of(port, sorted(seen))
    expect(kept == seen, "%d of %d blocks are as they were" % (sum(seen[number] == answer for number, answer in kept.items()), len(seen)))
    known = state_of(port, sorted(stood))
    expect(all(same_state(answers, stood[number]) for number, answers in known.items()), "older state changed over a restart")
    expect(recalled + len(known) >= 100 and len(known) == len(stood), "%d of %d states at the end, %d compared before, without %s" % (len(known), len(stood), recalled, sorted(set(stood) - set(known))[:5]))
    proofs = proofs_of(port, sorted(proved))
    expect(proofs == proved, "%d of %d proofs are as they were" % (sum(proved[number] == answers for number, answers in proofs.items()), len(proved)))
    expect(len(proofs) >= 10 and proved_again >= 20, "%d proofs at the end, %d compared before" % (len(proofs), proved_again))
    expect(lives >= 5 and compared >= 100 and len(kept) >= 100, "%d lives, %d answers compared, %d of %d at the end: too few to mean anything" % (lives, compared, len(kept), len(seen)))
    siege.note = "%d lives, %d answers compared, %d of %d blocks at the end" % (lives, compared + len(kept), len(kept), len(seen)) + ", %d states compared, %d of %d at the end" % (recalled + len(known), len(known), len(stood)) + ", proofs at %d blocks" % (proved_again + len(proofs))


def history_forgets_a_fork(siege):
    honest, digest = siege.chain("honest", BLOCKS)
    evil, worse = siege.chain("evil", BLOCKS, fork_at=300)
    peers = ["127.%d.0.1,%s,%d,%d" % (part, blocks, BLOCKS, BLOCKS) for part, blocks in ((2, evil), (3, evil), (1, honest))]
    enodes, voices, signer, _ = siege.serve(peers, ["127.1.0.1,%s,%d,50,%s" % (honest, BLOCKS - 40, siege.path("cue"))])
    child, log = siege.node(enodes, voices, signer, extra=FEW_IN_MEMORY)
    stands_at(siege, child, log, BLOCKS, worse, 60)
    numbers = range(1, BLOCKS + 1, 7)
    wrong = history_of(serving_port(siege, log), numbers)
    strange = state_of(serving_port(siege, log), numbers)
    strange_proofs = proofs_of(serving_port(siege, log), numbers)
    expect(len(wrong) == len(numbers), "%d of %d blocks of the first chain are there" % (len(wrong), len(numbers)))
    open(siege.path("cue"), "w").close()
    stands_at(siege, child, log, BLOCKS, digest, 60)
    right = history_of(serving_port(siege, log), numbers)
    states = state_of(serving_port(siege, log), numbers)
    proofs = proofs_of(serving_port(siege, log), numbers)
    expect(len(strange_proofs) == len(proofs) == len(numbers), "proofs at %d and %d of %d blocks are there" % (len(strange_proofs), len(proofs), len(numbers)))
    expect(all((proofs[number] == strange_proofs[number]) == (number < 300) for number in numbers), "the proofs of the two chains are mixed up")
    expect(len(strange) == len(states) == len(numbers), "state of %d and %d of %d blocks is there" % (len(strange), len(states), len(numbers)))
    expect(all((states[number] == strange[number]) == (number < 300) for number in numbers), "the state of the two chains is mixed up")
    expect(len(right) == len(numbers), "%d of %d blocks of the second chain are there" % (len(right), len(numbers)))
    expect(all((right[number] == wrong[number]) == (number < 300) for number in numbers), "the two chains are mixed up")
    child.terminate()
    expect(siege.exit_of(child, log, 30) == 0, "the node did not stop in order")
    child, log = siege.node(enodes, voices, signer, extra=FEW_IN_MEMORY)
    port = serving_port(siege, log)
    expect(history_of(port, numbers) == right, "the history changed over a restart")
    expect(state_of(port, numbers) == states, "older state changed over a restart")
    expect(proofs_of(port, numbers) == proofs, "older proofs changed over a restart")
    for number in numbers:
        if number >= 300:
            block = wrong[number][0]
            answers = ask(port, [("eth_getBlockByHash", [block["hash"], False]), ("eth_getLogs", [{"blockHash": block["hash"]}])] + [("eth_getTransactionReceipt", [tx["hash"]]) for tx in block["transactions"]])
            still = [tx["hash"] for tx in right[number][0]["transactions"]]
            expect(not answers[0].get("result") and not answers[1].get("result"), "block %d of the first chain is back" % number)
            for tx, answer in zip(block["transactions"], answers[2:]):
                receipt = answer.get("result")
                expect(not receipt or receipt["blockHash"] != block["hash"], "a transaction of the first chain is back in block %d" % number)
                expect(bool(receipt) or tx["hash"] not in still, "a transaction of both chains is gone")
    siege.note = "%d blocks of a fork gone" % sum(number >= 300 for number in numbers)


CASES = [plain, follows, asked_while_following, rpc_port_taken, clock_two_hours_fast, clock_two_hours_slow, orphans_replayed, wrong_root, wrong_withdrawals, wrong_gas, wrong_limit, wrong_time, wrong_root_while_following, invented_short, milestones, invented_long, invented_until_signed, invented_until_outvoted, invented_beyond_undo, claims_too_much, claims_the_impossible,
         wrong_credit, stride_stop, killed_often, killed_with_torn_writes, failing_maps, power_cut_at_first_start, power_cut_while_running, failing_writes, failing_syncs, failing_opens, full_disk, few_files, history_through_kills, history_forgets_a_fork, asked_to_stop, builds_after_following, two_on_one_directory, too_little_memory]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("cases", nargs="*")
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--sizes", type=lambda text: [int(size) for size in text.split(",")], default=[2, 280, 300, 340])
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--strides", action="store_true")
    parser.add_argument("--rpc", action="store_true")
    options = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
    tools = build()
    if options.build_only:
        return
    failed = []

    def run(case):
        siege = Siege(case.__name__, tools, options)
        began = time.time()
        try:
            case(siege)
            siege.judge()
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
