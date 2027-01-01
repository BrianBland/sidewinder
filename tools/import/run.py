import json
import os
import subprocess
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import workspace

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORK = os.environ.get("SW_IMPORT_DIR", "/tmp/sw-import")
RPC = os.environ.get("SW_BASE_RPC", "")
DB = os.environ.get("SW_RETH_MDBX", "")
STORES = os.environ.get("SW_COIL_DIR", "")
HASHES = 256
LARGE_STORAGE = str(1 << 20)
USAGE = """usage: ./sidewinder import [--db FILE] [--rpc URL] [--out DIR] [--name NAME] [--block N] [--threads N]

Reads the state out of a reth database and writes it as a sidewinder snapshot, DIR/NAME-N/coil.*,
where N is the block the database stands at. The database is opened read-only and is not changed.

  --db FILE      reth's db/mdbx.dat                        (default $SW_RETH_MDBX)
  --rpc URL      JSON-RPC of the reth node on that database (default $SW_BASE_RPC)
  --out DIR      where snapshots are kept                   (default $SW_COIL_DIR)
  --name NAME    first part of the snapshot's directory name (default mainnet)
  --block N      the block to import, when it should not be asked of the node
  --threads N    importer threads (default: every core)
  --build-only   build the importer and print its path
  -h, --help     this text

What it needs:
  * reth stopped at a block: running, answering JSON-RPC, and not importing new blocks. Its AccountHashing and
    StorageHashing stage checkpoints must both be at block N, which is where a node that was shut down cleanly
    stands. The importer reads reth's hashed tables and checks at the end that they did not change meanwhile.
  * the node is asked for N (eth_syncing, or eth_blockNumber when it reports no sync) and for the state root,
    hash and parent of block N (eth_getBlockByNumber), for its header (debug_getRawHeader) and for the hashes
    of the 256 blocks before it, which contracts can ask for. The importer itself checks that the database is at N.
  * room in DIR for the whole state. Base mainnet in late 2026: about 0.75 TB.
    Fast NVMe on both sides; the pass is limited by reading the database.
  * time: hours, not days, on a machine with many cores. RESULT ok and a .READY file beside the snapshot mean
    that it is whole and has the state root of block N.

Then build the root frontier from it, which reads every entry back and checks the state root, and start the node
(docs/NODE.md, Snapshots):
  ./sidewinder frontier --store DIR/NAME-N/coil --out DIR/rootd-N/state
  ./sidewinder run --coil DIR/NAME-N/coil --overlay NODE/coil --roots DIR/rootd-N/state

Building uses cargo; SW_IMPORT_DIR is the build directory and SW_TARGET_CPU the -C target-cpu (default native)."""


def build():
    return workspace.build(WORK, {"import_driver": os.path.join(ROOT, "tools", "import", "driver.rs")}, workspace.WHOLE)[0]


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


def write_hashes(address, prefix, block, header):
    before = [(number, rpc(address, "eth_getBlockByNumber", [hex(number), False])["hash"]) for number in range(max(0, block - HASHES), block)]
    lines = ["%d %s" % line for line in before] + ["%d %s %d" % (block, header["hash"], int(header["timestamp"], 16))]
    with open(prefix + ".hashes", "w") as out:
        out.write("\n".join(lines) + "\n")
    with open(prefix + ".hashes.header", "wb") as out:
        out.write(bytes.fromhex(rpc(address, "debug_getRawHeader", [hex(block)]).removeprefix("0x")))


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
    threads = take(arguments, "--threads", str(os.cpu_count()))
    if "--build-only" in arguments:
        print(build())
        return
    if arguments:
        sys.exit("import: unknown argument %s\n\n%s" % (arguments[0], USAGE))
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
    code = subprocess.run([binary, database, prefix, str(block), header["hash"], header["parentHash"], header["stateRoot"], LARGE_STORAGE, threads]).returncode
    if code != 0:
        sys.exit(code)
    write_hashes(address, prefix, block, header)
    with open(directory + ".READY", "w") as ready:
        ready.write(header["stateRoot"] + "\n")
    print("wrote %s.READY" % directory)
    print("next: ./sidewinder frontier --store %s --out %s" % (prefix, os.path.join(stores, "rootd-%d" % block, "state")))


if __name__ == "__main__":
    main()
