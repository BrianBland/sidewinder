import json
import os
import re
import subprocess
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import clauses

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CRATES = os.path.join(ROOT, "crates")
WORK = os.environ.get("SW_ROOTD_DIR", "/tmp/sw-rootd")
RPC = os.environ.get("SW_BASE_RPC", "")
PRESTATE = os.environ.get("SW_PRESTATE_DIR", os.path.join(ROOT, "fixtures", "large", "prestate"))


def deps_of(name):
    text = open(os.path.join(CRATES, name, "BUILD.bazel")).read()
    return sorted(set(re.findall(r'"//crates/([a-z0-9_]+)"', text)))


def closure(names):
    seen = []
    todo = list(names)
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.append(name)
        todo.extend(deps_of(name))
    return sorted(seen)


def build():
    direct = ["coil", "keccak", "keyed", "rlp", "rootd", "sys", "sysraw", "trie", "u256"]
    members = closure(direct)
    for name in members:
        directory = os.path.join(WORK, name)
        os.makedirs(directory, exist_ok=True)
        lines = ["[package]", 'name = "%s"' % name, 'version = "0.0.0"', 'edition = "2024"', "", "[lib]",
                 'path = "%s"' % clauses.root(name, WORK, CRATES), "", "[dependencies]"]
        lines += ['%s = { path = "../%s" }' % (dep, dep) for dep in deps_of(name)]
        lines += ["", "[lints.rust]", 'unexpected_cfgs = "allow"']
        open(os.path.join(directory, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    directory = os.path.join(WORK, "rootd_driver")
    os.makedirs(directory, exist_ok=True)
    lines = ["[package]", 'name = "rootd_driver"', 'version = "0.0.0"', 'edition = "2024"', "", "[[bin]]",
             'name = "rootd_driver"', 'path = "%s"' % os.path.join(ROOT, "tools", "rootd", "driver.rs"), "",
             "[dependencies]"]
    lines += ['%s = { path = "../%s" }' % (dep, dep) for dep in direct]
    open(os.path.join(directory, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    workspace = ["[workspace]", 'resolver = "2"',
                 "members = [" + ", ".join('"%s"' % member for member in members + ["rootd_driver"]) + "]", "",
                 "[profile.release]", "opt-level = 3", "debug = 1", "codegen-units = 1", 'panic = "abort"', ""]
    open(os.path.join(WORK, "Cargo.toml"), "w").write("\n".join(workspace))
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    env["RUSTFLAGS"] = "-C target-cpu=%s -A warnings" % os.environ.get("SW_TARGET_CPU", "native")
    subprocess.run(["cargo", "build", "-q", "--release", "-p", "rootd_driver"], cwd=WORK, env=env, check=True)
    return os.path.join(WORK, "target", "release", "rootd_driver")


def rpc(method, params):
    if not RPC:
        sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(RPC, body, {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(request, timeout=30))["result"]


def write_keys(path, limit):
    names = sorted(name for name in os.listdir(PRESTATE) if name.endswith(".json"))[:limit]
    with open(path, "w") as out:
        for name in names:
            record = json.load(open(os.path.join(PRESTATE, name)))
            out.write("B %d\n" % record["number"])
            for address in record["accounts"]:
                out.write("A %s\n" % address)
            for address, slots in record.get("storage", {}).items():
                for slot in slots:
                    out.write("S %s %s\n" % (address, slot.rjust(64, "0")))
    return len(names)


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


FRONTIER = """usage: tools/rootd/run.py frontier --store SNAPSHOT/coil --out DIR/state [--expected 0xROOT] [--threads N] [--arena-gb G] [--account-hint N]

Reads every account and slot of a snapshot once and writes the upper levels of the state trie, which the node
keeps in memory, as DIR/state.frontier and DIR/state.rootd. The snapshot is not changed.

  --store P      the snapshot written by tools/import/run.py (its files are P.pages, P.code, ...)
  --out P        where to write; the node takes the same P as --roots
  --expected R   the state root the result must have (default: the line in the snapshot's .READY file)
  --threads N    worker threads (default: every core)
  --arena-gb G   address space for the trie while it is built (default 48; Base mainnet in late 2026 fills 19)
  --account-hint N   the number of accounts, as the importer printed it; saves the pass that counts them

It ends with "frontier root equals header state root: true" and RESULT ok, or it writes nothing worth keeping.
Time: tens of minutes to an hour on many cores and NVMe. Memory: what the arena fills, about 20 GB for Base mainnet."""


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
    flags = ["--blocks", "0", "--verify", "0", "--save", "1", "--snapshot", out, "--expected", expected.removeprefix("0x"),
             "--threads", threads, "--arena-gb", arena, "--account-leaves", "1", "--storage-leaves", "8"]
    return store, out, flags + arguments


def frontier(binary, plan):
    store, out, flags = plan
    os.makedirs(os.path.dirname(out), exist_ok=True)
    os.makedirs(WORK, exist_ok=True)
    keys = os.path.join(WORK, "no-keys.txt")
    with open(keys, "w"):
        pass
    code = subprocess.run([binary, "bench", "--store", store, "--overlay", overlay(store), "--keys", keys] + flags).returncode
    if code == 0:
        print("wrote %s.frontier and %s.rootd; start the node with --roots %s" % (out, out, out))
    else:
        for suffix in (".frontier", ".rootd"):
            if os.path.exists(out + suffix):
                os.unlink(out + suffix)
        print("frontier: FAILED (code %d); nothing was kept at %s" % (code, out))
    return code


def main():
    arguments = sys.argv[1:]
    if not arguments or arguments[0] not in ("synth", "bench", "build", "open", "index", "replay", "frontier"):
        sys.exit("usage: run.py build | frontier --store PREFIX --out PREFIX | synth --out PREFIX ... | bench --store PREFIX [--header BLOCK] [--key-blocks N] ...")
    mode = arguments.pop(0)
    plan = frontier_plan(arguments) if mode == "frontier" else None
    binary = build()
    if mode == "build":
        print(binary)
        return
    if plan is not None:
        sys.exit(frontier(binary, plan))
    command = [binary, mode]
    if mode in ("bench", "open", "replay"):
        at = arguments.index("--store")
        arguments[at + 1] = os.path.expanduser(arguments[at + 1])
        if take(arguments, "--overlay", "1") == "1":
            command += ["--overlay", overlay(arguments[at + 1])]
    if mode == "bench":
        header = take(arguments, "--header", None)
        if header is not None:
            command += ["--expected", rpc("eth_getBlockByNumber", [hex(int(header)), False])["stateRoot"]]
        if "--keys" not in arguments:
            os.makedirs(WORK, exist_ok=True)
            keys = os.path.join(WORK, "keys.txt")
            count = write_keys(keys, int(take(arguments, "--key-blocks", "400")))
            print("keys: %d prestate blocks from %s" % (count, PRESTATE.replace(os.path.expanduser("~"), "~")))
            command += ["--keys", keys]
    sys.exit(subprocess.run(command + arguments).returncode)


if __name__ == "__main__":
    main()
