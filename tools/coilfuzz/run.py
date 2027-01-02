import argparse
import concurrent.futures
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import workspace

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORK = os.environ.get("SW_COILFUZZ_BUILD", "/tmp/sw-coilfuzz-build")
DATA = os.environ.get("SW_COILFUZZ_DIR", "/var/tmp/sw-coilfuzz")


def build():
    return workspace.build(WORK, {"coilfuzz_driver": os.path.join(ROOT, "tools", "coilfuzz", "driver.rs")})[0]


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
                   "--tight", str(int(seed % 4 != 0)), "--hands", str((4, 4, 1, 0)[seed // 2 % 4])]
        if args.crowded:
            command += ["--accounts", "5000", "--group-pages", "64", "--filter-pages", "16"]
        result = subprocess.run(command + args.extra, capture_output=True, text=True)
        return seed, result.returncode, (result.stdout + result.stderr).strip().splitlines()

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
