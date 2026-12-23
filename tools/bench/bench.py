import argparse
import importlib.util
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import clauses

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
WORK = os.environ.get("SW_BENCH_DIR", "/tmp/sw-bench")
DRIVER = os.path.join(ROOT, "crates", "evmbench", "src", "main.rs")
MEMBERS = ["executor", "evm", "chainspec", "u256", "keccak", "keyed", "types", "l1fee", "native"]


def replay_module():
    spec = importlib.util.spec_from_file_location("replay", os.path.join(ROOT, "tools", "replay", "replay.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def corpus_path(first, last, stride):
    return os.path.join(WORK, "corpus-%d-%d-%d.txt" % (first, last, stride))


def prepare(first, last, stride):
    replay = replay_module()
    path = corpus_path(first, last, stride)
    if os.path.exists(path):
        return path
    os.makedirs(WORK, exist_ok=True)
    index = replay.index_blocks()
    code_ids = {}
    temporary = "%s.%d" % (path, os.getpid())
    with open(temporary, "w") as out:
        for number in range(first, last + 1, stride):
            record = replay.load_block(index, number)
            prestate = json.load(open(replay.prestate_path(number)))
            block = record["block"]
            beacon = block.get("parentBeaconBlockRoot")
            for account in prestate["accounts"].values():
                if account and account["code"] and account["code"] not in code_ids:
                    code_ids[account["code"]] = len(code_ids)
                    out.write("code %d %s\n" % (code_ids[account["code"]], replay.load_code(account["code"])))
            out.write("block %d %d %d %s %s %s %s %s %d %d %s\n" % (
                int(block["number"], 16), int(block["timestamp"], 16), int(block["gasLimit"], 16),
                replay.strip(block["baseFeePerGas"]), replay.strip(block["miner"]), replay.strip(block["mixHash"]),
                replay.strip(block["parentHash"]), replay.strip(beacon) if beacon else "-", replay.CHAIN_ID,
                int(block["gasUsed"], 16), replay.strip(block["receiptsRoot"])))
            for raw, receipt in zip(record["raw_transactions"], record["receipts"]):
                to = receipt.get("to")
                out.write("tx %s %s %s\n" % (replay.strip(receipt["from"]), replay.strip(to) if to else "-",
                                             replay.strip(raw)))
            for address, account in prestate["accounts"].items():
                if account is None:
                    out.write("absent %s\n" % address)
                else:
                    code = str(code_ids[account["code"]]) if account["code"] else "-"
                    out.write("account %s %s %d %s\n" % (address, account["balance"], account["nonce"], code))
            for address, slots in prestate["storage"].items():
                for slot, value in slots.items():
                    out.write("storage %s %s %s\n" % (address, slot, value))
            for number_text, block_hash in prestate["blockhashes"].items():
                out.write("blockhash %s %s\n" % (number_text, block_hash))
    os.replace(temporary, path)
    return path


def build_rustc(tag):
    replay = replay_module()
    work = os.path.join(WORK, "cargo-" + tag)
    members = replay.closure(MEMBERS)
    os.makedirs(work, exist_ok=True)
    for name in members:
        directory = os.path.join(work, name)
        os.makedirs(directory, exist_ok=True)
        lines = ["[package]", 'name = "%s"' % name, 'version = "0.0.0"', 'edition = "2024"', "", "[lib]",
                 'path = "%s"' % clauses.root(name, work), "", "[dependencies]"]
        lines += ['%s = { path = "../%s" }' % (dep, dep) for dep in replay.deps_of(name)]
        lines += ["", "[lints.rust]", 'unexpected_cfgs = "allow"']
        open(os.path.join(directory, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    directory = os.path.join(work, "evmbench")
    os.makedirs(directory, exist_ok=True)
    lines = ["[package]", 'name = "evmbench"', 'version = "0.0.0"', 'edition = "2024"', "", "[[bin]]",
             'name = "evmbench"', 'path = "%s"' % DRIVER, "", "[dependencies]"]
    lines += ['%s = { path = "../%s" }' % (dep, dep) for dep in MEMBERS]
    open(os.path.join(directory, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    workspace = ["[workspace]", 'resolver = "2"',
                 "members = [" + ", ".join('"%s"' % member for member in members + ["evmbench"]) + "]", "",
                 "[profile.release]", "overflow-checks = true", "debug = 1", ""]
    open(os.path.join(work, "Cargo.toml"), "w").write("\n".join(workspace))
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    subprocess.run(["cargo", "build", "-q", "--release", "-p", "evmbench"], cwd=work, env=env, check=True)
    return os.path.join(work, "target", "release", "evmbench")


def build_rattle():
    subprocess.run(["bazel", "build", "//crates/evmbench:evmbench"], cwd=ROOT, check=True)
    return os.path.join(ROOT, "bazel-bin", "crates", "evmbench", "evmbench")


def run(binary, corpus, reps, core, top):
    command = [binary, corpus, str(reps), str(top)]
    if core is not None:
        command = ["taskset", "-c", str(core)] + command
    done = subprocess.run(command, stdout=subprocess.PIPE, check=True)
    return done.stdout.decode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--from", dest="first", type=int, default=71988786)
    parser.add_argument("--to", dest="last", type=int, default=71990672)
    parser.add_argument("--stride", type=int, default=1)
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--top", type=int, default=12)
    parser.add_argument("--core", type=int, default=None)
    parser.add_argument("--tag", default="main")
    parser.add_argument("--build", choices=["rustc", "rattle", "both"], default="both")
    parser.add_argument("--binary", default=None)
    arguments = parser.parse_args()
    corpus = prepare(arguments.first, arguments.last, arguments.stride)
    binaries = []
    if arguments.binary:
        binaries.append(("binary", arguments.binary))
    else:
        if arguments.build in ("rustc", "both"):
            binaries.append(("rustc-release", build_rustc(arguments.tag)))
        if arguments.build in ("rattle", "both"):
            binaries.append(("rattle-o3", build_rattle()))
    for label, binary in binaries:
        print("== %s %s" % (label, binary))
        sys.stdout.write(run(binary, corpus, arguments.reps, arguments.core, arguments.top))
        sys.stdout.flush()


if __name__ == "__main__":
    main()
