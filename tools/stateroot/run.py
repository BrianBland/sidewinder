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
WORK = os.environ.get("SW_STATEROOT_DIR", "/tmp/sw-stateroot")
RPC = os.environ.get("SW_BASE_RPC", "")
DB = os.environ.get("SW_RETH_MDBX", "")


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
    direct = ["mdbx", "stateroot", "trie"]
    members = closure(direct)
    for name in members:
        directory = os.path.join(WORK, name)
        os.makedirs(directory, exist_ok=True)
        lines = ["[package]", 'name = "%s"' % name, 'version = "0.0.0"', 'edition = "2024"', "", "[lib]",
                 'path = "%s"' % clauses.root(name, WORK, CRATES), "", "[dependencies]"]
        lines += ['%s = { path = "../%s" }' % (dep, dep) for dep in deps_of(name)]
        lines += ["", "[lints.rust]", 'unexpected_cfgs = "allow"']
        open(os.path.join(directory, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    directory = os.path.join(WORK, "stateroot_driver")
    os.makedirs(directory, exist_ok=True)
    lines = ["[package]", 'name = "stateroot_driver"', 'version = "0.0.0"', 'edition = "2024"', "", "[[bin]]",
             'name = "stateroot_driver"', 'path = "%s"' % os.path.join(ROOT, "tools", "stateroot", "driver.rs"), "",
             "[dependencies]"]
    lines += ['%s = { path = "../%s" }' % (dep, dep) for dep in direct]
    open(os.path.join(directory, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    workspace = ["[workspace]", 'resolver = "2"',
                 "members = [" + ", ".join('"%s"' % member for member in members + ["stateroot_driver"]) + "]", "",
                 "[profile.release]", "opt-level = 3", "debug = 1", "codegen-units = 1", 'panic = "abort"', ""]
    open(os.path.join(WORK, "Cargo.toml"), "w").write("\n".join(workspace))
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    env["RUSTFLAGS"] = "-C target-cpu=native -A warnings"
    subprocess.run(["cargo", "build", "-q", "--release", "-p", "stateroot_driver"], cwd=WORK, env=env, check=True)
    return os.path.join(WORK, "target", "release", "stateroot_driver")


def rpc(method, params):
    if not RPC:
        sys.exit("set SW_BASE_RPC to the JSON-RPC URL of a Base mainnet node")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(RPC, body, {"content-type": "application/json"})
    return json.load(urllib.request.urlopen(request, timeout=30))["result"]


def hashing_block():
    stages = {stage["name"]: int(stage["block"], 16) for stage in rpc("eth_syncing", [])["stages"]}
    if stages["AccountHashing"] != stages["StorageHashing"]:
        sys.exit("AccountHashing and StorageHashing checkpoints differ: %r" % stages)
    return stages["AccountHashing"]


def main():
    arguments = sys.argv[1:]
    block = None
    if "--block" in arguments:
        at = arguments.index("--block")
        block = int(arguments[at + 1])
        del arguments[at:at + 2]
    binary = build()
    if not DB:
        sys.exit("stateroot: set SW_RETH_MDBX to db/mdbx.dat of a synced Base reth node")
    if block is None:
        block = hashing_block()
    header = rpc("eth_getBlockByNumber", [hex(block), False])
    work = os.environ.get("SW_STATEROOT_OUT", WORK)
    command = [binary, "--db", DB, "--block", str(block), "--expected", header["stateRoot"],
               "--log", os.path.join(work, "stateroot.log"), "--state", os.path.join(work, "shards.%d.txt" % block)]
    sys.exit(subprocess.run(command + arguments).returncode)


if __name__ == "__main__":
    main()
