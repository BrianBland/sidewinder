"""Runs the engine tests of execution-spec-tests from Prague on through the node's own payload path.

  python3 -I tools/node/engine_fixtures.py --fixtures DIR [--jobs N] [--every N] [--only TEXT] [--filter TEXT]

Every test gets a store of its own. Each payload goes in as the JSON a consensus client sends,
each valid one becomes the head, and the last block goes back to the first one and forth again.
The accounts and slots of the store are compared with the fixture each time; every --reopen-th
store is also closed and opened again.
"""
import argparse
import ctypes
import importlib.util
import os
import subprocess
import sys
import tempfile

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("node_run", os.path.join(here, "run.py"))
node = importlib.util.module_from_spec(spec)
spec.loader.exec_module(node)

PR_SET_THP_DISABLE = 41
NETWORKS = ("prague", "osaka", "amsterdam", "bpo")


def small_pages():
    if ctypes.CDLL(None, use_errno=True).prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0) != 0:
        print("huge pages stay on: every test makes a store of its own, which is slow with them")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fixtures", required=True)
    parser.add_argument("--build", default=os.environ.get("SW_ENGINE_FIXTURES_DIR", "/tmp/sw-engine-fixtures"))
    parser.add_argument("--room", default="")
    parser.add_argument("--driver", default="")
    parser.add_argument("--filter", default="")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--build-only", action="store_true")
    args, rest = parser.parse_known_args()
    driver = args.driver or node.build(args.build, extra=["--cfg", "engine_fixtures"])
    if args.build_only:
        print(driver)
        return
    files = []
    for directory, _, names in os.walk(args.fixtures):
        network = os.path.relpath(directory, args.fixtures).split(os.sep)[0].removeprefix("for_")
        if network.startswith(NETWORKS):
            files += [os.path.join(directory, name) for name in names if name.endswith(".json") and args.filter in os.path.join(directory, name)]
    files.sort(key=lambda path: (-os.path.getsize(path), path))
    small_pages()
    with tempfile.TemporaryDirectory(dir=args.room or None) as room:
        listing = os.path.join(room, "files")
        with open(listing, "w") as out:
            out.write("\n".join(files) + "\n")
        running = []
        for part in range(args.jobs):
            heard = open(os.path.join(room, f"out-{part}"), "w+")
            command = [driver, "engine_fixtures", "--files", listing, "--room", room, "--part", str(part), "--parts", str(args.jobs)] + rest
            running.append((part, heard, subprocess.Popen(command, stdout=heard, stderr=subprocess.STDOUT)))
        total, bad = {}, 0
        for part, heard, child in running:
            code = child.wait()
            heard.seek(0)
            lines = heard.read().splitlines()
            faults = [line for line in lines if line.startswith("X\t")]
            print("\n".join(faults[:200]))
            bad += len(faults)
            summary = next((line for line in lines if line.startswith("D\t")), "")
            if code != 0 or not summary:
                bad += 1
                with open(os.path.join(room, f"log-{part}")) as log:
                    last = log.read().splitlines()[-1:]
                print(f"X\tpart {part} ended with {code} in {last}\n" + "\n".join(lines[-12:]))
            for field in summary.split("\t")[1:]:
                name, value = field.split("=")
                total[name] = total.get(name, 0) + int(value)
        print("total\t" + "\t".join(f"{name}={value}" for name, value in total.items()))
        if bad or not total.get("tests"):
            sys.exit(1)


if __name__ == "__main__":
    main()
