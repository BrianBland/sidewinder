import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import workspace

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORK = os.environ.get("SW_ROOTD_DIR", "/tmp/sw-rootd")


def build():
    return workspace.build(WORK, {"rootd_driver": os.path.join(ROOT, "tools", "rootd", "driver.rs")}, workspace.WHOLE)[0]


def overlay(prefix):
    directory = os.path.join(WORK, "overlay-" + os.path.basename(os.path.dirname(prefix)))
    os.makedirs(directory, exist_ok=True)
    for name in os.listdir(directory):
        os.unlink(os.path.join(directory, name))
    return os.path.join(directory, os.path.basename(prefix))


def take(arguments, name, default):
    if name in arguments:
        at = arguments.index(name)
        value = arguments[at + 1]
        del arguments[at:at + 2]
        return value
    return default


FRONTIER = """usage: ./sidewinder frontier --store SNAPSHOT/coil --out DIR/state [--expected 0xROOT] [--threads N] [--arena-gb G]

Reads every account and slot of a snapshot and writes the upper levels of the state trie, which the node
keeps in memory, as DIR/state.fpages and DIR/state.fstate. The snapshot is not changed.

  --store P      the snapshot written by ./sidewinder import (its files are P.pages, P.code, ...)
  --out P        where to write; the node takes the same P as --roots
  --expected R   the state root the result must have (default: the line in the snapshot's .READY file)
  --threads N    worker threads (default: every core)
  --arena-gb G   address space for the trie while it is built (default 48; Base mainnet in late 2026 fills 11)

It ends with "frontier root equals header state root: true" and RESULT ok, or it writes nothing worth keeping.
Time: about a quarter of an hour on many cores and NVMe. Memory: what the arena fills and as much again for the pages, about 22 GB for Base mainnet."""


def frontier_plan(arguments):
    if "-h" in arguments or "--help" in arguments or "--store" not in arguments or "--out" not in arguments:
        sys.exit(FRONTIER)
    store = os.path.abspath(os.path.expanduser(take(arguments, "--store", "")))
    out = os.path.abspath(os.path.expanduser(take(arguments, "--out", "")))
    expected = take(arguments, "--expected", None)
    threads = take(arguments, "--threads", str(os.cpu_count() or 1))
    arena = take(arguments, "--arena-gb", "48")
    if not os.path.exists(store + ".pages"):
        sys.exit("frontier: no snapshot at %s (expected %s.pages)" % (store, store))
    ready = os.path.dirname(store) + ".READY"
    if expected is None and os.path.exists(ready):
        with open(ready) as found:
            expected = found.read().strip()
    if not expected:
        sys.exit("frontier: give the state root of the snapshot's block with --expected 0xROOT (no %s)" % ready)
    flags = ["--snapshot", out, "--expected", expected.removeprefix("0x"), "--threads", threads, "--arena-gb", arena]
    return store, out, flags + arguments


def frontier(binary, plan):
    store, out, flags = plan
    os.makedirs(os.path.dirname(out), exist_ok=True)
    code = subprocess.run([binary, "--store", store, "--overlay", overlay(store)] + flags).returncode
    if code == 0:
        print("wrote %s.fpages and its state file; start the node with --roots %s" % (out, out))
    else:
        for suffix in (".fpages", ".fpages1", ".fstate", ".fstate1"):
            if os.path.exists(out + suffix):
                os.unlink(out + suffix)
        print("frontier: FAILED (code %d); nothing was kept at %s" % (code, out))
    return code


def main():
    arguments = sys.argv[1:]
    if not arguments or arguments[0] not in ("build", "frontier"):
        sys.exit("usage: run.py build | frontier --store PREFIX --out PREFIX")
    mode = arguments.pop(0)
    plan = frontier_plan(arguments) if mode == "frontier" else None
    binary = build()
    if plan is None:
        print(binary)
        return
    sys.exit(frontier(binary, plan))


if __name__ == "__main__":
    main()
