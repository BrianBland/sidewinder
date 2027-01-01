"""Runs the test data of go-ethereum's tracers (eth/tracers/internal/tracetest/testdata) through ours.

  python3 -I tools/traces/run.py DIRECTORY

Every case of London or a later fork must give the same JSON. The cases of older forks run
under the rules of Paris and are compared without their gas; how many agree is only told.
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
    parser.add_argument("directory", nargs="?", default="")
    parser.add_argument("--work", default=os.environ.get("SW_TRACES_DIR", "/tmp/sw-traces"))
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--show", action="store_true", help="print both answers of a case that differs")
    args = parser.parse_args()
    driver, = workspace.build(args.work, {"traces_driver": os.path.join(here, "driver.rs")})
    if args.build_only:
        print(driver)
        return
    if not args.directory:
        parser.error("the directory of the test data is missing")
    sys.exit(subprocess.run([driver, args.directory] + (["--show"] if args.show else [])).returncode)


if __name__ == "__main__":
    main()
