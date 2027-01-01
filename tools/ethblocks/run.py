"""Runs the blockchain tests of execution-spec-tests from Prague's last block on through both executors.

  python3 -I tools/ethblocks/run.py --fixtures DIR [--lies N] [--only TEXT] [--every N --from K]

Every block goes through the serial run, which also builds its access list, through the
scheduler (before Amsterdam) and through the run that follows the access list. All must
give the verdict of the fixture and its state root. --lies N changes the list of every
valid block in every way of lies.rs, N times, and wants all of them refused.
--networks DIR checks the built-in networks against their genesis files instead.
"""
import argparse
import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(here))
import workspace


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fixtures", default=os.environ.get("EEST_BLOCKS", ""))
    parser.add_argument("--work", default=os.environ.get("SW_ETHBLOCKS_DIR", "/tmp/sw-ethblocks"))
    parser.add_argument("--filter", default="")
    parser.add_argument("--networks", default="")
    parser.add_argument("--build-only", action="store_true")
    args, rest = parser.parse_known_args()
    driver, = workspace.build(args.work, {"ethblocks_driver": os.path.join(here, "driver.rs")})
    if args.build_only:
        print(driver)
        return
    if args.networks:
        sys.exit(subprocess.run([driver, "--networks", args.networks]).returncode)
    if not args.fixtures:
        parser.error("--fixtures or EEST_BLOCKS names the directory of the blockchain tests")
    files = []
    for d, _, names in os.walk(args.fixtures):
        files += [os.path.join(d, name) for name in names if name.endswith(".json") and args.filter in os.path.join(d, name)]
    files.sort(key=lambda path: (-os.path.getsize(path), path))
    listing = os.path.join(args.work, f"files-{os.getpid()}")
    with open(listing, "w") as out:
        out.write("\n".join(files) + "\n")
    done = subprocess.run([driver, "--files", listing] + rest, stdout=subprocess.PIPE, text=True)
    os.unlink(listing)
    print(done.stdout, end="")
    if done.returncode != 0 or not done.stdout.rstrip().endswith("faults\t0"):
        sys.exit(1)


if __name__ == "__main__":
    main()
