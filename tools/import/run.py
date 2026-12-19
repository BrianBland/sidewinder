import json
import os
import re
import subprocess
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CRATES = os.path.join(ROOT, "crates")
WORK = os.environ.get("SW_IMPORT_DIR", "/tmp/sw-import")
RPC = os.environ.get("SIDEWINDER_BASE_RPC", "http://localhost:18545")
DB = os.environ.get("SW_RETH_MDBX", os.path.expanduser("~/eth/base/reth-data/db/mdbx.dat"))
STORES = os.environ.get("SW_COIL_DIR", os.path.expanduser("~/work/coil"))
FILES = [".pages", ".code", ".meta", ".dwb", ".journal", ".wal.0000000000000001"]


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
                 'path = "%s"' % os.path.join(CRATES, name, "src", "lib.rs"), "", "[dependencies]"]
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
    env["RUSTFLAGS"] = "-C target-cpu=native -A warnings"
    subprocess.run(["cargo", "build", "-q", "--release", "-p", "import_driver"], cwd=WORK, env=env, check=True)
    return os.path.join(WORK, "target", "release", "import_driver")


def rpc(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(RPC, body, {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(request, timeout=30))["result"]


def hashing_block():
    stages = {stage["name"]: int(stage["block"], 16) for stage in rpc("eth_syncing", [])["stages"]}
    if stages["AccountHashing"] != stages["StorageHashing"]:
        sys.exit("AccountHashing and StorageHashing checkpoints differ: %r" % stages)
    return stages["AccountHashing"]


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
    block = None
    if "--block" in arguments:
        at = arguments.index("--block")
        block = int(arguments[at + 1])
        del arguments[at:at + 2]
    if "--build-only" in arguments:
        print(build())
        return
    binary = build()
    if block is None:
        block = hashing_block()
    header = rpc("eth_getBlockByNumber", [hex(block), False])
    directory = os.path.join(STORES, "mainnet-%d" % block)
    os.makedirs(directory, exist_ok=True)
    prefix = os.path.join(directory, "coil")
    command = [binary, "--db", DB, "--out", prefix, "--block", str(block), "--expected", header["stateRoot"],
               "--hash", header["hash"], "--parent", header["parentHash"], "--log", os.path.join(directory, "import.log")]
    code = subprocess.run(command + arguments).returncode
    sizes(prefix)
    full = "--shards" not in arguments and "--code-limit" not in arguments
    checked = "--mode" not in arguments or arguments[arguments.index("--mode") + 1] in ("all", "verify")
    if code == 0 and full and checked:
        open(directory + ".READY", "w").write(header["stateRoot"] + "\n")
        print("wrote %s.READY" % directory)
    sys.exit(code)


if __name__ == "__main__":
    main()
