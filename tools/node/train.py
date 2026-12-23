import argparse
import glob
import gzip
import os
import shlex
import shutil
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, here)
import run

USAGE = """Builds the node with counters, runs it, and writes the profile that later builds use to lay out the code.
Each --with is one run of tools/node/run.py with those flags, each --drive one of the node itself, each --command
one of anything else, with {driver} in it replaced by the path of the node, for instance:
  --with "--genesis fixtures/base-sepolia/genesis.json.gz --datadir NEW --duration 120"
  --drive "--replay-chain BLOCKS --datadir NEW --parallel 4 --jit 16"
  --command "BENCHMARK --node-binary {driver}"
Code that no run reaches is taken for cold and built small, so cover what has to be fast: sync, replay and building.
Needs llvm-profdata of the same LLVM version as rustc: rustup component add llvm-tools.
The profile fits one release of rustc only and is named after it; run.py ignores it with any other."""


def merger(env):
    sysroot = subprocess.run(["rustc", "--print", "sysroot"], env=env, stdout=subprocess.PIPE, text=True, check=True).stdout.strip()
    found = glob.glob(os.path.join(sysroot, "lib", "rustlib", "*", "bin", "llvm-profdata")) + [shutil.which("llvm-profdata") or ""]
    return next((path for path in found if path), "") or sys.exit("train: no llvm-profdata; run: rustup component add llvm-tools")


def main(argv):
    parser = argparse.ArgumentParser(prog="tools/node/train.py", description=USAGE, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    parser.add_argument("--work", required=True, help="build directory and place for the raw counts")
    parser.add_argument("--with", dest="runs", action="append", default=[], metavar="FLAGS")
    parser.add_argument("--drive", action="append", default=[], metavar="FLAGS")
    parser.add_argument("--command", dest="commands", action="append", default=[], metavar="COMMAND")
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--out", default="")
    args = parser.parse_args(argv)
    env = run.toolchain()
    release, merge = run.release_of(env), merger(env)
    raw = os.path.join(os.path.abspath(args.work), "raw")
    driver = run.build(args.work, ["-Cprofile-generate=" + raw])
    if args.build_only:
        print(driver)
        return 0
    shutil.rmtree(raw, ignore_errors=True)
    launcher = [sys.executable, "-I", os.path.join(here, "run.py"), "--driver", driver]
    log = os.path.join(args.work, "train.log")
    runs = [[driver] + shlex.split(flags) for flags in args.drive] + [launcher + shlex.split(flags) for flags in args.runs]
    runs += [[word.replace("{driver}", driver) for word in shlex.split(line)] for line in args.commands]
    for command in runs:
        with open(log, "ab") as said:
            done = subprocess.run(command, stdout=said, stderr=subprocess.STDOUT)
        counts = glob.glob(os.path.join(raw, "*.profraw"))
        print("train: %s: exit code %d, %d raw files" % (shlex.join(command), done.returncode, len(counts)), flush=True)
        if done.returncode != 0 or not counts:
            sys.exit("train: this run failed; its output is in " + log)
    out = args.out or os.path.join(here, "profile", "rustc-%s.profdata.gz" % release)
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    merged = os.path.join(args.work, "merged.profdata")
    subprocess.run([merge, "merge", "-o", merged] + sorted(glob.glob(os.path.join(raw, "*.profraw"))), check=True)
    with open(merged, "rb") as whole, open(out, "wb") as packed:
        packed.write(gzip.compress(whole.read(), 9, mtime=0))
    print("train: %s, %d KB" % (out, os.path.getsize(out) // 1024))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
