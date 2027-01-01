import argparse
import concurrent.futures
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import workspace

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.join(ROOT, "tools", "fuzz")
BUILD = os.environ.get("SW_FUZZ_BUILD", "/tmp/sw-fuzz-build")
WORK = os.environ.get("SW_FUZZ_DIR", "/var/tmp/sw-fuzz")
COVERAGE = ["-Cpasses=sancov-module", "-Cllvm-args=-sanitizer-coverage-level=3", "-Cllvm-args=-sanitizer-coverage-inline-8bit-counters",
            "-Cllvm-args=-sanitizer-coverage-pc-table", "-Cllvm-args=-sanitizer-coverage-trace-compares"]
KINDS = {
    "cover": (["-Ctarget-cpu=native"], True),
    "asan": (["-Ctarget-cpu=native", "-Zsanitizer=address"], True),
    "native": (["-Ctarget-cpu=native"], False),
    "plain": (["-Ctarget-cpu=x86-64-v2"], False),
}


def build(kind):
    flags, covered = KINDS[kind]
    workspace.write(BUILD, {"fuzz_driver": os.path.join(HERE, "driver.rs")}, ["[profile.release]", *workspace.CHECKED], {"fuzz_engine": os.path.join(HERE, "engine.rs")})
    wrapper = os.path.join(BUILD, "covered.sh")
    if not os.path.exists(wrapper):
        plain = " ".join(f"'{flag}'" for flag in COVERAGE)
        script = '#!/bin/sh\ncase " $* " in\n*" --crate-name fuzz_engine "*) exec "$@" ;;\n*" --crate-name "*) exec "$@" ' + plain + ' ;;\nesac\nexec "$@"\n'
        open(wrapper, "w").write(script)
        os.chmod(wrapper, 0o755)
    env = dict(workspace.toolchain(), RUSTFLAGS=" ".join(flags + ["-Awarnings"]))
    if covered:
        env["RUSTC_WORKSPACE_WRAPPER"] = wrapper
    if kind == "asan":
        env["RUSTC_BOOTSTRAP"] = "1"
    target = os.path.join(BUILD, "target-" + kind)
    command = ["cargo", "build", "-q", "--release", "-p", "fuzz_driver", "--target-dir", target, "--target", "x86_64-unknown-linux-gnu"]
    if subprocess.run(command, cwd=BUILD, env=env).returncode != 0:
        sys.exit(f"fuzz: {kind} build failed")
    return os.path.join(target, "x86_64-unknown-linux-gnu", "release", "fuzz_driver")


def fuzz(driver, target, seconds, seed, extra):
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:allocator_may_return_null=1")
    process = subprocess.Popen([driver, target, "--work", WORK, "--seconds", str(seconds), "--seed", str(seed)] + extra,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    out, err = process.communicate()
    lines = out.decode("utf-8", "replace").splitlines()
    if process.returncode != 0:
        findings = os.path.join(WORK, "findings")
        current = os.path.join(findings, f".current-{target}-{process.pid}")
        name = os.path.join(findings, f"{target}-crash-{seed}")
        if os.path.exists(current):
            raw = open(current, "rb").read()
            open(name, "wb").write(raw[8:8 + int.from_bytes(raw[:8], "little")])
            os.remove(current)
        open(name + ".txt", "wb").write(err[-20000:])
        lines.append(f"found crash rc={process.returncode} -> {name}")
    return target, lines


def digests(driver, target):
    run = subprocess.run([driver, target, "--work", WORK, "--digest"], capture_output=True)
    return dict(line.split(" ", 1) for line in run.stdout.decode().splitlines()), run.returncode


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=20)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--seed", type=int, default=int(time.time()))
    parser.add_argument("--only", default="")
    parser.add_argument("--asan", action="store_true")
    parser.add_argument("--compare", action="store_true")
    args = parser.parse_args()
    if args.compare:
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            native, plain = pool.map(build, ["native", "plain"])
        targets = subprocess.run([native, "--list"], capture_output=True, text=True).stdout.split()
        targets = [target for target in targets if args.only in target]
        bad = total = 0
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            pairs = [(target, pool.submit(digests, native, target), pool.submit(digests, plain, target)) for target in targets]
            for target, one, two in pairs:
                (left, left_rc), (right, right_rc) = one.result(), two.result()
                wrong = [name for name in left if left[name] != right.get(name)]
                total += len(left)
                bad += len(wrong) + (left_rc != 0) + (right_rc != 0)
                for name in wrong[:5]:
                    print(f"differs {target} {name}: {left[name]} / {right.get(name)}")
        print(f"fuzz: compared {total} inputs in {len(targets)} targets, {bad} differ")
        sys.exit(1 if bad else 0)
    driver = build("asan" if args.asan else "cover")
    targets = subprocess.run([driver, "--list"], capture_output=True, text=True).stdout.split()
    targets = [target for target in targets if args.only in target]
    jobs = [(target, args.seed + turn) for turn in range(args.rounds) for target in targets]
    os.makedirs(os.path.join(WORK, "findings"), exist_ok=True)
    known = set(os.listdir(os.path.join(WORK, "findings")))
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        extra = ["--no-limits"] if args.asan else []
        for target, lines in pool.map(lambda job: fuzz(driver, job[0], args.seconds, job[1], extra), jobs):
            for line in lines:
                print(line, flush=True)
    fresh = [name for name in os.listdir(os.path.join(WORK, "findings")) if name not in known and name.endswith(".txt")]
    print(f"fuzz: {len(targets)} targets, {len(fresh)} new findings")
    sys.exit(1 if fresh else 0)


if __name__ == "__main__":
    main()
