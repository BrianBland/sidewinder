import argparse
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import clauses

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, "..", "elnet"))
sys.dont_write_bytecode = True
import run as elnet

DIRECT = ["chainspec", "derive", "discv5", "elnet", "hex", "http", "kzg", "l1rpc", "node", "safehead", "sys"]


def manifest(work, name, kind, path, deps):
    os.makedirs(os.path.join(work, name), exist_ok=True)
    lines = ["[package]", f'name = "{name}"', 'version = "0.0.0"', 'edition = "2024"', "", kind, f'name = "{name}"', f'path = "{path}"', "", "[dependencies]"]
    lines += [f'{dep} = {{ path = "../{dep}" }}' for dep in deps]
    lines += ["", "[lints.rust]", 'unexpected_cfgs = "allow"']
    open(os.path.join(work, name, "Cargo.toml"), "w").write("\n".join(lines) + "\n")


def build(work):
    names = set()
    for name in DIRECT:
        elnet.closure(name, names)
    for name in sorted(names):
        manifest(work, name, "[lib]", clauses.root(name, work, elnet.crates_dir), elnet.deps_of(name))
    manifest(work, "safehead_driver", "[[bin]]", os.path.join(here, "driver.rs"), DIRECT)
    members = ", ".join(f'"{name}"' for name in sorted(names) + ["safehead_driver"])
    open(os.path.join(work, "Cargo.toml"), "w").write(f'[workspace]\nresolver = "2"\nmembers = [{members}]\n\n[profile.release]\nopt-level = 3\noverflow-checks = true\ndebug = 1\n')
    env = dict(os.environ, RUSTFLAGS="-A warnings")
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    if subprocess.run(["cargo", "build", "-q", "--release", "-p", "safehead_driver"], cwd=work, env=env).returncode != 0:
        sys.exit("safehead: driver build failed")
    return os.path.join(work, "target", "release", "safehead_driver")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", default=os.environ.get("SW_SAFEHEAD_DIR", "/tmp/sw-safehead"))
    parser.add_argument("--rpc", default=elnet.default_rpc, required=not elnet.default_rpc)
    parser.add_argument("--l1", default=os.environ.get("SW_L1_RPC"), required="SW_L1_RPC" not in os.environ)
    parser.add_argument("--beacon", default=os.environ.get("SW_L1_BEACON"), required="SW_L1_BEACON" not in os.environ)
    parser.add_argument("--count", type=int, default=9000)
    parser.add_argument("--back", type=int, default=0)
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument("--build-only", action="store_true")
    args = parser.parse_args()
    driver = build(args.work)
    if args.build_only:
        return
    block = lambda tag: elnet.call(args.rpc, "eth_getBlockByNumber", [tag, False])
    last = int(block("latest")["number"], 16) - args.back
    head = block(hex(last))
    command = [driver, "--first", str(last - args.count + 1), "--last", str(last), "--anchor", head["hash"], "--timestamp", str(int(head["timestamp"], 16)),
               "--seconds", str(args.seconds), "--l1", args.l1, "--beacon", args.beacon]
    peers = len(command)
    for enode in elnet.chain_bootnodes(elnet.default_chains, False):
        command += ["--bootnode", enode]
    for enode in elnet.trusted_peers(elnet.default_compose):
        command += ["--peer", enode]
    if len(command) == peers:
        sys.exit("safehead: no peers; set SW_BASE_CHAINS to crates/common/chains/src/config.rs of a base/base checkout")
    process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    wrong, checked, behind = 0, 0, []
    for line in process.stdout:
        parts = line.rstrip("\n").split("\t")
        if parts[0] == "S":
            continue
        print(line, end="", flush=True)
        if parts[0] == "C":
            theirs = block("safe")
            behind.append(int(theirs["number"], 16) - int(parts[4]))
            print(f"O\ttheir_safe\t{int(theirs['number'], 16)}\tours_minus_theirs\t{-behind[-1]}", flush=True)
        if parts[0] == "Z":
            theirs = block(hex(int(parts[1])))
            checked += 1
            wrong += theirs["hash"] != parts[2]
    print(f"finalized checked {checked} wrong {wrong}")
    sys.exit(1 if wrong or process.wait() != 0 else 0)


if __name__ == "__main__":
    main()
