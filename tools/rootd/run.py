import json
import os
import re
import subprocess
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CRATES = os.path.join(ROOT, "crates")
WORK = os.environ.get("SW_ROOTD_DIR", "/tmp/sw-rootd")
RPC = os.environ.get("SIDEWINDER_BASE_RPC", "http://localhost:18545")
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
    direct = ["coil", "keccak", "rlp", "rootd", "sys", "sysraw", "trie", "u256"]
    members = closure(direct)
    for name in members:
        directory = os.path.join(WORK, name)
        os.makedirs(directory, exist_ok=True)
        lines = ["[package]", 'name = "%s"' % name, 'version = "0.0.0"', 'edition = "2024"', "", "[lib]",
                 'path = "%s"' % os.path.join(CRATES, name, "src", "lib.rs"), "", "[dependencies]"]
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
    env["RUSTFLAGS"] = "-C target-cpu=native -A warnings"
    subprocess.run(["cargo", "build", "-q", "--release", "-p", "rootd_driver"], cwd=WORK, env=env, check=True)
    return os.path.join(WORK, "target", "release", "rootd_driver")


def rpc(method, params):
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


def shadow(prefix):
    directory = os.path.join(WORK, "shadow-" + os.path.basename(os.path.dirname(prefix)))
    os.makedirs(directory, exist_ok=True)
    twin = os.path.join(directory, os.path.basename(prefix))
    for name in os.listdir(directory):
        os.unlink(os.path.join(directory, name))
    for suffix in (".pages", ".code"):
        os.symlink(prefix + suffix, twin + suffix)
    with open(prefix + ".meta", "rb") as source, open(twin + ".meta", "wb") as target:
        target.write(source.read())
    return twin


def take(arguments, name, default):
    if name in arguments:
        at = arguments.index(name)
        value = arguments[at + 1]
        del arguments[at:at + 2]
        return value
    return default


def main():
    arguments = sys.argv[1:]
    if not arguments or arguments[0] not in ("synth", "bench", "build"):
        sys.exit("usage: run.py build | synth --out PREFIX ... | bench --store PREFIX [--header BLOCK] [--key-blocks N] ...")
    mode = arguments.pop(0)
    binary = build()
    if mode == "build":
        print(binary)
        return
    command = [binary, mode]
    if mode == "bench":
        if take(arguments, "--shadow", "1") == "1":
            at = arguments.index("--store")
            arguments[at + 1] = shadow(os.path.expanduser(arguments[at + 1]))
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
