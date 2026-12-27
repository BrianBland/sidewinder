"""Builds blocks for Ethereum out of a pool of made up transactions, for speed and for a second judge.

  python3 -I tools/ethbuild/run.py speed prague|osaka|amsterdam MEGAGAS ROUNDS WORKERS [POOL]
  python3 -I tools/ethbuild/run.py cases DIRECTORY COUNT SEED

speed prints the time from the order to the empty and to the first full block, cold and
with the pool executed ahead, of one improvement and of handing the payload out, each as
shortest/median, and the parts of the first full block. Every
block handed out is executed again by the serial run and must come out with its hash.
cases writes small blocks of random and hostile transactions with the state before them;
tools/ethbuild/judge.py runs them through the Python specification.
"""
import importlib.util
import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("eest_run", os.path.join(os.path.dirname(here), "eest", "run.py"))
eest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(eest)

USES = ("chainspec", "ethbuilder", "ethmaker", "ethereum", "ethsim", "evm", "json", "keyed", "payload", "poolservice", "sched", "txpool", "types", "u256")


def main():
    work = os.environ.get("SW_ETHBUILD_DIR", "/tmp/sw-ethbuild")
    driver = eest.build(work, os.path.join(here, "driver.rs"), USES, "ethbuild_driver")
    if sys.argv[1:] == ["build"]:
        print(driver)
        return
    sys.exit(subprocess.run([driver] + sys.argv[1:]).returncode)


if __name__ == "__main__":
    main()
