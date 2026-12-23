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
WORK = os.environ.get("SW_IMPORT_DIR", "/tmp/sw-import")
RPC = os.environ.get("SW_BASE_RPC", "")
DB = os.environ.get("SW_RETH_MDBX", "")
STORES = os.environ.get("SW_COIL_DIR", "")
FILES = [".pages", ".code", ".meta", ".dwb", ".journal", ".wal.0000000000000001"]
USAGE = """usage: tools/import/run.py [--db FILE] [--rpc URL] [--out DIR] [--name NAME] [--block N] [importer flags]

Reads the state out of a reth database and writes it as a sidewinder snapshot, DIR/NAME-N/coil.*,
where N is the block the database stands at. The database is opened read-only and is not changed.

  --db FILE      reth's db/mdbx.dat                        (default $SW_RETH_MDBX)
  --rpc URL      JSON-RPC of the reth node on that database (default $SW_BASE_RPC)
  --out DIR      where snapshots are kept                   (default $SW_COIL_DIR)
  --name NAME    first part of the snapshot's directory name (default mainnet)
  --block N      the block to import, when it should not be asked of the node
  --threads N    importer threads (default: every core)
  --mode M       all (default: import, then read everything back and check the state root), import, verify, spot
  --build-only   build the importer and print its path
  -h, --help     this text

What it needs:
  * reth stopped at a block: running, answering JSON-RPC, and not importing new blocks. Its AccountHashing and
    StorageHashing stage checkpoints must both be at block N, which is where a node that was shut down cleanly
    stands. The importer reads reth's hashed tables and checks at the end that they did not change meanwhile.
  * the node is asked for N (eth_syncing, or eth_blockNumber when it reports no sync) and for the state root,
    hash and parent of block N (eth_getBlockByNumber). The importer itself checks that the database is at N.
  * room in DIR for the whole state, a little under the size of reth's own state tables. Base mainnet in late
    2026: about 1.5 TB. Fast NVMe on both sides; the pass is limited by reading the database.
  * time: hours, not days, on a machine with many cores. The last part reads every entry back and recomputes
    the state root, so a snapshot that ends with RESULT ok and a .READY file beside it is a checked one.

Then build the root frontier from it and start the node (docs/NODE.md, Snapshots):
  tools/rootd/run.py frontier --store DIR/NAME-N/coil --out DIR/rootd-N/state
  ./sidewinder run --coil DIR/NAME-N/coil --overlay NODE/coil --roots DIR/rootd-N/state --anchor N --rpc URL

Building uses cargo; SW_IMPORT_DIR is the build directory and SW_TARGET_CPU the -C target-cpu (default native)."""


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
    direct = ["coil", "import", "keccak", "mdbx", "stateroot", "sys", "sysraw", "trie", "u256"]
    members = closure(direct)
    for name in members:
        directory = os.path.join(WORK, name)
        os.makedirs(directory, exist_ok=True)
        lines = ["[package]", 'name = "%s"' % name, 'version = "0.0.0"', 'edition = "2024"', "", "[lib]",
                 'path = "%s"' % clauses.root(name, WORK, CRATES), "", "[dependencies]"]
        lines += ['%s = { path = "../%s" }' % (dep, dep) for dep in deps_of(name)]
        lines += ["", "[lints.rust]", 'unexpected_cfgs = "allow"']
        open(os.path.join(directory, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    directory = os.path.join(WORK, "import_driver")
    os.makedirs(directory, exist_ok=True)
    lines = ["[package]", 'name = "import_driver"', 'version = "0.0.0"', 'edition = "2024"', "", "[[bin]]",
             'name = "import_driver"', 'path = "%s"' % os.path.join(ROOT, "tools", "import", "driver.rs"), "",
             "[dependencies]"]
    lines += ['%s = { path = "../%s" }' % (dep, dep) for dep in direct]
    open(os.path.join(directory, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    workspace = ["[workspace]", 'resolver = "2"',
                 "members = [" + ", ".join('"%s"' % member for member in members + ["import_driver"]) + "]", "",
                 "[profile.release]", "opt-level = 3", "debug = 1", "codegen-units = 1", 'panic = "abort"', ""]
    open(os.path.join(WORK, "Cargo.toml"), "w").write("\n".join(workspace))
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    env["RUSTFLAGS"] = "-C target-cpu=%s -A warnings" % os.environ.get("SW_TARGET_CPU", "native")
    subprocess.run(["cargo", "build", "-q", "--release", "-p", "import_driver"], cwd=WORK, env=env, check=True)
    return os.path.join(WORK, "target", "release", "import_driver")


def rpc(address, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(address, body, {"content-type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            answer = json.load(response)
    except (OSError, ValueError) as error:
        sys.exit("import: no answer from the reth node at %s (%s).\n"
                 "        It must be running on the database being imported; give its address with --rpc URL." % (address, error))
    if "result" not in answer or answer["result"] is None:
        sys.exit("import: %s answered %s with %s" % (address, method, json.dumps(answer.get("error", answer))))
    return answer["result"]


def hashing_block(address):
    syncing = rpc(address, "eth_syncing", [])
    if syncing is False:
        block = int(rpc(address, "eth_blockNumber", []), 16)
        print("import: the node reports no sync in progress; taking its head, block %d" % block)
        return block
    if not isinstance(syncing, dict) or "stages" not in syncing:
        sys.exit("import: the node at %s does not report its stages (eth_syncing answered %s).\n"
                 "        Is it reth? If it is, give the block its database stands at with --block N." % (address, json.dumps(syncing)))
    stages = {stage["name"]: int(stage["block"], 16) for stage in syncing["stages"]}
    if stages.get("AccountHashing") is None or stages.get("AccountHashing") != stages.get("StorageHashing"):
        sys.exit("import: reth's AccountHashing and StorageHashing checkpoints differ or are missing: %r\n"
                 "        Let it finish the block it is on, stop it cleanly and start it again without peers." % stages)
    return stages["AccountHashing"]


def take(arguments, name, default):
    if name in arguments:
        at = arguments.index(name)
        if at + 1 >= len(arguments):
            sys.exit("import: %s needs a value" % name)
        value = arguments[at + 1]
        del arguments[at:at + 2]
        return value
    return default


def sizes(prefix):
    logical = 0
    physical = 0
    for suffix in FILES:
        try:
            status = os.stat(prefix + suffix)
        except FileNotFoundError:
            continue
        logical += status.st_size
        physical += status.st_blocks * 512
        print("size %s logical %d on-disk %d" % (suffix, status.st_size, status.st_blocks * 512))
    print("size total logical %d on-disk %d (%.1f GiB)" % (logical, physical, physical / 2**30))


def main():
    arguments = sys.argv[1:]
    if "-h" in arguments or "--help" in arguments:
        print(USAGE)
        return
    database = os.path.expanduser(take(arguments, "--db", DB))
    address = take(arguments, "--rpc", RPC)
    stores = os.path.expanduser(take(arguments, "--out", STORES))
    name = take(arguments, "--name", "mainnet")
    block = take(arguments, "--block", None)
    if "--build-only" in arguments:
        print(build())
        return
    if not os.path.isfile(database):
        sys.exit("import: no reth database at %s\n        Give the path of reth's db/mdbx.dat with --db FILE.\n\n%s" % (database or "(none given)", USAGE))
    if not address or not stores:
        sys.exit("import: give the reth node with --rpc URL and the snapshot directory with --out DIR")
    block = hashing_block(address) if block is None else int(block)
    header = rpc(address, "eth_getBlockByNumber", [hex(block), False])
    binary = build()
    directory = os.path.join(stores, "%s-%d" % (name, block))
    os.makedirs(directory, exist_ok=True)
    prefix = os.path.join(directory, "coil")
    command = [binary, "--db", database, "--out", prefix, "--block", str(block), "--expected", header["stateRoot"],
               "--hash", header["hash"], "--parent", header["parentHash"], "--log", os.path.join(directory, "import.log")]
    code = subprocess.run(command + arguments).returncode
    sizes(prefix)
    full = "--shards" not in arguments and "--code-limit" not in arguments
    checked = "--mode" not in arguments or arguments[arguments.index("--mode") + 1] in ("all", "verify")
    if code == 0 and full and checked:
        with open(directory + ".READY", "w") as ready:
            ready.write(header["stateRoot"] + "\n")
        print("wrote %s.READY" % directory)
        print("next: tools/rootd/run.py frontier --store %s --out %s" % (prefix, os.path.join(stores, "rootd-%d" % block, "state")))
    elif code != 0:
        print("import: the importer stopped with code %d; its last lines are in %s" % (code, os.path.join(directory, "import.log")))
    sys.exit(code)


if __name__ == "__main__":
    main()
