#!/usr/bin/env python3
import argparse
import os
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import build

SHOWN = ("CHECK", "TX", "VERIFIED", "WRONG", "SYNC")


def step(name, command, sign):
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    lines = done.stdout.decode("utf-8", "replace").splitlines()
    for line in lines:
        if line.split("\t")[0].split(" ")[0] in SHOWN or line.startswith("E\tstopped"):
            print(line[:400], flush=True)
    good = done.returncode == 0 and any(line.startswith(sign) for line in lines)
    print("%s: %s" % (name, "ok" if good else "FAILED"), flush=True)
    return good


def count(path):
    try:
        with open(path, "rb") as lines:
            return sum(1 for _ in lines)
    except OSError:
        return 0


def wait(what, seconds):
    until = time.time() + seconds
    while time.time() < until:
        if what():
            return True
        time.sleep(0.25)
    return False


def two_nodes(driver, home, fillers, megabits, kill_after):
    heads, port = os.path.join(home, "heads"), str(random.randrange(20000, 30000))
    first, second = os.path.join(home, "first"), os.path.join(home, "second")
    os.makedirs(first)
    os.makedirs(second)

    def serve(log):
        return subprocess.Popen([driver, "sync_check", "serve", first, heads, port, "120", str(fillers), str(megabits)], stdout=open(log, "wb"), stderr=subprocess.STDOUT)

    server = serve(os.path.join(home, "first.log"))
    if not wait(lambda: count(heads) >= 290 or server.poll() is not None, 600) or server.poll() is not None:
        ended = server.poll()
        server.kill()
        last = open(os.path.join(home, "first.log"), "rb").read().decode("utf-8", "replace").splitlines()[-3:]
        print("two nodes: FAILED, the first node stood at %d blocks, exit %s: %s" % (count(heads), ended, " | ".join(last)[:600]), flush=True)
        return False
    log = os.path.join(home, "second.log")
    client = subprocess.Popen([driver, "sync_check", "sync", second, heads, port], stdout=open(log, "wb"), stderr=subprocess.STDOUT)
    time.sleep(kill_after)
    midway = client.poll() is None
    server.send_signal(signal.SIGKILL)
    server.wait()
    at_kill = count(heads)
    time.sleep(3)
    server = serve(os.path.join(home, "first_again.log"))
    wait(lambda: client.poll() is not None, 600)
    ended = client.poll()
    if ended is None:
        client.kill()
    grew = count(heads) > at_kill
    server.kill()
    server.wait()
    lines = open(log, "rb").read().decode("utf-8", "replace").splitlines()
    for line in lines:
        if line.startswith("SYNC") or line.startswith("E\tstopped"):
            print(line[:400], flush=True)
    good = ended == 0 and midway and grew and any(line.startswith("SYNC\tdone") for line in lines)
    print("two nodes, the first killed with %d blocks while the second synced (%s), then %d blocks: %s" % (at_kill, "midway" if midway else "too late", count(heads), "ok" if good else "FAILED"), flush=True)
    return good


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", default=os.environ.get("SW_NODE_DIR", "/tmp/sw-node") + "-peers")
    parser.add_argument("--driver", default="")
    parser.add_argument("--blocks", type=int, default=40)
    parser.add_argument("--rounds", type=int, default=3000)
    parser.add_argument("--fillers", type=int, default=100000)
    parser.add_argument("--megabits", type=int, default=16)
    parser.add_argument("--kill-after", type=float, default=6.0)
    parser.add_argument("--only", default="")
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    driver = args.driver or build.build(args.work, extra=["--cfg", "engine_fixtures"])
    os.makedirs(args.work, exist_ok=True)
    home = tempfile.mkdtemp(prefix="peers-", dir=args.work)
    good = True
    if args.only in ("", "serve"):
        dump = os.path.join(home, "dump.tsv")
        os.makedirs(os.path.join(home, "data"))
        good &= step("answers proved by the node's own verifier", [driver, "serve_check", os.path.join(home, "data"), str(args.blocks), str(args.rounds), dump], "CHECK\tdone")
        good &= step("answers proved again in Python", [sys.executable, "-I", os.path.join(here, "serve_verify.py"), dump], "VERIFIED\tA")
    if args.only in ("", "transactions"):
        good &= step("transactions between four nodes", [driver, "tx_check"], "TX\tdone")
    if args.only in ("", "sync"):
        good &= two_nodes(driver, home, args.fillers, args.megabits, args.kill_after)
    if not args.keep:
        shutil.rmtree(home, ignore_errors=True)
    print("peers_test: %s" % ("all ok" if good else "FAILED"))
    sys.exit(0 if good else 1)


if __name__ == "__main__":
    main()
