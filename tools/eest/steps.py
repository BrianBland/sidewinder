import argparse
import collections
import io
import json
import multiprocessing
import os
import random
import subprocess
import sys
import tempfile

FORKS = ("Paris", "Shanghai", "Cancun", "Prague", "Osaka", "Amsterdam")
SSTORE = 0x55
MOST_FILE = 8 << 20
CALLS = (0xF1, 0xF2, 0xF4, 0xFA)


def our_groups(driver, path, scratch):
    if os.path.exists(scratch):
        os.remove(scratch)
    done = subprocess.run([driver, "--steps", scratch, path], capture_output=True, env={"RUST_MIN_STACK": "67108864"})
    rows = [line.split("\t") for line in done.stdout.decode("utf-8", "replace").splitlines() if line.startswith("R\t")]
    groups, steps = [], []
    if done.returncode != 0 or not os.path.exists(scratch):
        return rows, groups
    with open(scratch, "rb") as file:
        for line in file:
            if line.startswith(b'{"stateRoot"'):
                groups.append((json.loads(line)["stateRoot"], steps))
                steps = []
            else:
                steps.append(line)
    os.remove(scratch)
    return rows, groups


def their_steps(text):
    steps = []
    for line in text.splitlines():
        if line.startswith('{"pc"'):
            step = json.loads(line)
            if isinstance(step["op"], str) and step["op"].startswith("0x"):
                continue
            steps.append(step)
    return steps


def difference(ours, theirs):
    for at, (raw, want) in enumerate(zip(ours, theirs)):
        step = json.loads(raw)
        failed = want.get("error", "Revert") != "Revert"
        pairs = [("pc", step["pc"], want["pc"]), ("depth", step["depth"], want["depth"]), ("memSize", step["memSize"], want["memSize"])]
        pairs.append(("gas", int(step["gas"], 16), int(want["gas"], 16)))
        pairs.append(("stack", [int(word, 16) for word in step["stack"]], [int(word, 16) for word in want["stack"]]))
        if isinstance(want["op"], int):
            pairs.append(("op", step["op"], want["op"]))
        if want.get("stateGas") is not None:
            pairs.append(("stateGas", int(step["stateGas"], 16), int(want["stateGas"], 16)))
        pairs.append(("error", bool(step.get("error")), failed))
        if not failed:
            if want.get("stateGas") is None or step["op"] not in CALLS:
                pairs.append(("gasCost", int(step["gasCost"], 16), int(want["gasCost"], 16)))
            if step["op"] != SSTORE:
                pairs.append(("refund", step["refund"], want["refund"]))
        for name, left, right in pairs:
            if left != right:
                return f"step {at} pc {want['pc']} op {want.get('opName')}: {name} is {str(left)[:200]}, not {str(right)[:200]}"
    if len(ours) != len(theirs):
        return f"{len(ours)} steps, not {len(theirs)}"
    return None


def compare(job):
    driver, paths, most_steps, most_cases, seed = job
    from execution_testing.evm_tools.statetest import read_test_cases, run_test_case
    from execution_testing.evm_tools.t8n import ForkCache

    found = collections.Counter()
    notes = []
    choose = random.Random(seed)
    with tempfile.TemporaryDirectory() as directory, ForkCache() as cache:
        for path in paths:
            if os.path.getsize(path) > MOST_FILE:
                found["files too large"] += 1
                continue
            cases = [case for case in read_test_cases(path) if case.fork_name in FORKS]
            if not cases:
                continue
            rows, groups = our_groups(driver, path, os.path.join(directory, "steps"))
            if len(cases) != len(groups) or len(rows) != len(cases):
                notes.append(f"{path}: {len(groups)} cases of ours, {len(cases)} of theirs")
                found["unpaired"] += 1
                continue
            chosen = range(len(cases)) if len(cases) <= most_cases else sorted(choose.sample(range(len(cases)), most_cases))
            for at in chosen:
                case, (root, ours) = cases[at], groups[at]
                if len(ours) > most_steps:
                    found["too long"] += 1
                    continue
                out = io.StringIO()
                try:
                    result = run_test_case(case, cache, t8n_extra=["--trace", "--trace.nomemory", "--trace.noreturndata"], output_basedir=out)
                except Exception as error:
                    found["not run by the specification"] += 1
                    notes.append(f"{case.key}: {type(error).__name__} {str(error)[:200]}")
                    continue
                if bytes(result.state_root) != bytes.fromhex(case.post["hash"][2:]):
                    found["the specification disagrees with the fixture"] += 1
                    continue
                wrong = difference(ours, their_steps(out.getvalue()))
                if wrong is None and root != case.post["hash"]:
                    wrong = "another state root"
                if wrong is None:
                    found["same " + case.fork_name] += 1
                    found["steps"] += len(ours)
                else:
                    found["different"] += 1
                    notes.append(f"{case.key} {case.fork_name}[{case.index}]: {wrong}")
    return found, notes


def main():
    parser = argparse.ArgumentParser(description="Compares every step of state tests with the Python execution specifications.")
    parser.add_argument("--driver", required=True, help="the driver that run.py builds")
    parser.add_argument("--specs", required=True, help="a checkout of the execution specifications")
    parser.add_argument("--fixtures", required=True, nargs="+")
    parser.add_argument("--every", type=int, default=1, help="one of so many fixture files")
    parser.add_argument("--cases", type=int, default=8, help="at most so many cases of one file")
    parser.add_argument("--steps", type=int, default=20000, help="leave out longer cases")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--filter", default="")
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    for part in ("src", os.path.join("packages", "testing", "src")):
        sys.path.insert(0, os.path.join(args.specs, part))
    files = []
    for top in args.fixtures:
        for directory, _, names in os.walk(top):
            files += [os.path.join(directory, name) for name in names if name.endswith(".json")]
    files = sorted(path for path in files if args.filter in path)
    random.Random(args.seed).shuffle(files)
    files = files[:: args.every]
    chunk = max(1, min(8, len(files) // args.jobs))
    jobs = [(args.driver, files[at : at + chunk], args.steps, args.cases, args.seed + at) for at in range(0, len(files), chunk)]
    total = collections.Counter()
    with multiprocessing.Pool(args.jobs, maxtasksperchild=4) as pool:
        for found, notes in pool.imap_unordered(compare, jobs):
            total += found
            for note in notes:
                print(note, flush=True)
    for name, count in sorted(total.items()):
        print(f"{count}\t{name}")
    sys.exit(1 if total["different"] or total["unpaired"] or not total["steps"] else 0)


if __name__ == "__main__":
    main()
