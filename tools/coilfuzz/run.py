import argparse
import concurrent.futures
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import clauses

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CRATES = os.path.join(ROOT, "crates")
WORK = os.environ.get("SW_COILFUZZ_BUILD", "/tmp/sw-coilfuzz-build")
DATA = os.environ.get("SW_COILFUZZ_DIR", "/var/tmp/sw-coilfuzz")
DIRECT = ["coil", "keccak", "keyed", "u256", "sysraw"]


def deps_of(name):
    text = open(os.path.join(CRATES, name, "BUILD.bazel")).read()
    return sorted(set(re.findall(r'"//crates/([a-z0-9_]+)"', text)))


def closure(names):
    seen = []
    queue = list(names)
    while queue:
        name = queue.pop()
        if name in seen:
            continue
        seen.append(name)
        queue.extend(deps_of(name))
    return sorted(seen)


def build():
    members = closure(DIRECT)
    for name in members:
        directory = os.path.join(WORK, name)
        os.makedirs(directory, exist_ok=True)
        lines = ["[package]", 'name = "%s"' % name, 'version = "0.0.0"', 'edition = "2024"', "", "[lib]",
                 'path = "%s"' % clauses.root(name, WORK, CRATES), "", "[dependencies]"]
        lines += ['%s = { path = "../%s" }' % (dep, dep) for dep in deps_of(name)]
        lines += ["", "[lints.rust]", 'unexpected_cfgs = "allow"']
        open(os.path.join(directory, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    directory = os.path.join(WORK, "coilfuzz_driver")
    os.makedirs(directory, exist_ok=True)
    lines = ["[package]", 'name = "coilfuzz_driver"', 'version = "0.0.0"', 'edition = "2024"', "", "[[bin]]",
             'name = "coilfuzz_driver"', 'path = "%s"' % os.path.join(ROOT, "tools", "coilfuzz", "driver.rs"), "",
             "[dependencies]"]
    lines += ['%s = { path = "../%s" }' % (dep, dep) for dep in DIRECT]
    open(os.path.join(directory, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    workspace = ["[workspace]", 'resolver = "2"',
                 "members = [" + ", ".join('"%s"' % member for member in members + ["coilfuzz_driver"]) + "]", "",
                 "[profile.release]", "opt-level = 3", "debug = 1", "overflow-checks = true", ""]
    open(os.path.join(WORK, "Cargo.toml"), "w").write("\n".join(workspace))
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    env["RUSTFLAGS"] = "-C target-cpu=native -A warnings"
    if subprocess.run(["cargo", "build", "-q", "--release", "-p", "coilfuzz_driver"], cwd=WORK, env=env).returncode != 0:
        sys.exit("coilfuzz: build failed")
    return os.path.join(WORK, "target", "release", "coilfuzz_driver")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", type=int, default=16)
    parser.add_argument("--first", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--blocks", type=int, default=6000)
    parser.add_argument("--crowded", action="store_true")
    parser.add_argument("extra", nargs="*")
    args = parser.parse_args()
    binary = build()
    os.makedirs(DATA, exist_ok=True)

    def one(seed):
        command = [binary, "--dir", DATA, "--seed", str(seed), "--blocks", str(args.blocks),
                   "--sieve", str(int(seed % 4 != 0)), "--hands", str((4, 4, 1, 0)[seed // 2 % 4])]
        if args.crowded:
            command += ["--accounts", "5000", "--account-bits", "4", "--small-bits", "1"]
        result = subprocess.run(command + args.extra, capture_output=True, text=True)
        return seed, result.returncode, result.stdout.strip().splitlines()

    failed = []
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        for seed, code, lines in pool.map(one, range(args.first, args.first + args.seeds)):
            print(lines[-1] if lines else "seed %d produced no output (exit %d)" % (seed, code))
            if code != 0:
                failed.append(seed)
                for line in lines[:-1][:8]:
                    print("    " + line)
    print("coilfuzz: %d seeds, failed %s" % (args.seeds, failed))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
