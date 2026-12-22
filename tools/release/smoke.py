import argparse
import hashlib
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

MUST_PASS = ("platform", "cpu", "kernel", "io_uring", "binary", "glibc")
USAGE = """Unpacks a release archive in an empty place and runs it the way a stranger would: no Rust on PATH, an empty HOME.
Checks the archive against the SHA256SUMS beside it and every file against the list inside, runs ./sidewinder check,
then ./sidewinder run for --seconds and stops it with an interrupt. It passes when the node started on its packed
binary, wrote the genesis state and stopped cleanly; if peers answered it must also have executed blocks."""


def fail(text):
    sys.stdout.write("smoke: FAILED: %s\n" % text)
    sys.stdout.flush()
    sys.exit(1)


def digest(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def verify_outside(archive):
    sums = os.path.join(os.path.dirname(archive), "SHA256SUMS")
    if not os.path.exists(sums):
        return "no SHA256SUMS beside the archive"
    with open(sums) as handle:
        listed = dict(reversed(line.split()) for line in handle.read().splitlines() if line.strip())
    name = os.path.basename(archive)
    if listed.get(name) != digest(archive):
        fail("%s is not the file SHA256SUMS names" % name)
    return "matches SHA256SUMS"


def unpack(archive, place):
    with tarfile.open(archive) as tar:
        tar.extractall(place, filter="data")
    tops = os.listdir(place)
    if len(tops) != 1:
        fail("the archive unpacks to %d top entries, not one directory" % len(tops))
    top = os.path.join(place, tops[0])
    with open(os.path.join(top, "SHA256SUMS")) as handle:
        lines = handle.read().splitlines()
    for line in lines:
        wanted, path = line.split("  ", 1)
        if digest(os.path.join(top, path)) != wanted:
            fail("%s differs from the checksum packed with it" % path)
    found = sorted(os.path.relpath(os.path.join(folder, name), top) for folder, _, names in os.walk(top) for name in names)
    if found != sorted([line.split("  ", 1)[1] for line in lines] + ["SHA256SUMS"]):
        fail("the archive holds files its checksum list does not name")
    return top, len(lines)


def bare_environment(place):
    tools = os.path.join(place, "path")
    home = os.path.join(place, "home")
    os.makedirs(tools)
    os.makedirs(home)
    os.symlink(sys.executable, os.path.join(tools, "python3"))
    if shutil.which("cargo", path=tools) or shutil.which("rustc", path=tools):
        fail("cargo is still reachable")
    return {"PATH": tools, "HOME": home, "LANG": "C.UTF-8"}


def check(top, env, network, datadir):
    done = subprocess.run([os.path.join(top, "sidewinder"), "check", "--network", network, "--datadir", datadir], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    sys.stdout.write(done.stdout)
    lines = {}
    for line in done.stdout.splitlines():
        parts = re.split(r"\s{2,}", line.strip(), maxsplit=2)
        if len(parts) == 3:
            lines[parts[1]] = (parts[0], parts[2])
    for name in MUST_PASS:
        if name not in lines:
            fail("check printed no %s line" % name)
        if lines[name][0] == "FAIL":
            fail("check: %s: %s" % (name, lines[name][1]))
    if not lines["binary"][1].startswith("packed "):
        fail("check would not run a packed binary: %s" % lines["binary"][1])
    if "rust" in lines:
        fail("check still looks for Rust in a packed tree")
    return lines["binary"][1]


def run(top, env, network, datadir, seconds):
    command = [os.path.join(top, "sidewinder"), "run", "--no-check", "--network", network, "--datadir", datadir]
    process = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
    seen = []

    def interrupt():
        time.sleep(seconds)
        try:
            os.killpg(process.pid, signal.SIGINT)
        except OSError:
            pass

    threading.Thread(target=interrupt, daemon=True).start()
    for line in process.stdout:
        seen.append(line)
        sys.stdout.write(line)
        sys.stdout.flush()
    code = process.wait()
    process.stdout.close()
    text = "".join(seen)
    if "building the node" in text:
        fail("the launcher built from source instead of running the packed binary")
    if "using the packed " not in text:
        fail("the launcher did not say it runs a packed binary")
    log = os.path.join(datadir, "sidewinder.log")
    logged = ""
    if os.path.exists(log):
        with open(log, errors="replace") as handle:
            logged = handle.read()
    if "\tgenesis\tinitialized\t" not in logged:
        fail("the node did not write the genesis state (exit code %d)" % code)
    stopped = re.search(r"stopped cleanly at block ([0-9,]+)", text)
    if code != 0 or stopped is None:
        fail("the node did not stop cleanly on an interrupt (exit code %d)" % code)
    block = int(stopped.group(1).replace(",", ""))
    answered = "peers answer" in text
    if answered and block == 0:
        fail("peers answered but no block was executed in %d seconds" % seconds)
    return block, answered


def main(argv):
    parser = argparse.ArgumentParser(prog="tools/release/smoke.py", description=USAGE, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    parser.add_argument("archive")
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--network", default="base-sepolia")
    parser.add_argument("--place", default="", help="an empty or new directory to work in (default: a temporary one, removed afterwards)")
    parser.add_argument("--need-blocks", action="store_true", help="fail when no peer answered, instead of passing on the start and the clean stop alone")
    args = parser.parse_args(argv)
    archive = os.path.abspath(args.archive)
    place = os.path.abspath(args.place) if args.place else tempfile.mkdtemp(prefix="sidewinder-smoke-")
    os.makedirs(place, exist_ok=True)
    if os.listdir(place):
        fail("%s is not empty" % place)
    try:
        print("smoke: %s %s" % (os.path.basename(archive), verify_outside(archive)))
        top, count = unpack(archive, os.path.join(place, "unpacked"))
        print("smoke: unpacked %d files, each matches the list inside" % count)
        env = bare_environment(place)
        datadir = os.path.join(place, "data")
        print("smoke: check says: %s" % check(top, env, args.network, datadir))
        block, answered = run(top, env, args.network, datadir, args.seconds)
        if not answered and args.need_blocks:
            fail("no peer answered in %d seconds" % args.seconds)
        if answered:
            print("smoke: ok: reached block %d of %s in %d seconds and stopped cleanly" % (block, args.network, args.seconds))
        else:
            print("smoke: ok, but no peer answered in %d seconds: only the start, the genesis state and the clean stop were checked" % args.seconds)
    finally:
        if not args.place:
            shutil.rmtree(place, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
