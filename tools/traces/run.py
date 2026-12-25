"""Runs the test data of go-ethereum's tracers (eth/tracers/internal/tracetest/testdata) through ours.

  python3 -I tools/traces/run.py DIRECTORY

Every case of London or a later fork must give the same JSON. The cases of older forks run
under the rules of Paris and are compared without their gas; how many agree is only told.
"""
import argparse
import importlib.util
import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("eest_run", os.path.join(os.path.dirname(here), "eest", "run.py"))
eest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(eest)

USES = ("eest", "evm", "executor", "hex", "json", "keccak", "keyed", "sched", "tracer", "types", "u256")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("directory", nargs="?", default="")
    parser.add_argument("--work", default=os.environ.get("SW_TRACES_DIR", "/tmp/sw-traces"))
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--show", action="store_true", help="print both answers of a case that differs")
    args = parser.parse_args()
    driver = eest.build(args.work, os.path.join(here, "driver.rs"), USES, "traces_driver")
    if args.build_only:
        print(driver)
        return
    if not args.directory:
        parser.error("the directory of the test data is missing")
    sys.exit(subprocess.run([driver, args.directory] + (["--show"] if args.show else [])).returncode)


if __name__ == "__main__":
    main()
