import argparse
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(root, "tools", "node"))
import packed

PLAIN = [
    ("sidewinder", "sidewinder"),
    ("tools/node/launch.py", "tools/node/launch.py"),
    ("tools/node/l1_launch.py", "tools/node/l1_launch.py"),
    ("tools/node/packed.py", "tools/node/packed.py"),
    ("tools/node/preflight.py", "tools/node/preflight.py"),
    ("tools/node/run.py", "tools/node/run.py"),
    ("tools/node/status.py", "tools/node/status.py"),
    ("fixtures/base-mainnet/genesis.json.gz", "fixtures/base-mainnet/genesis.json.gz"),
    ("fixtures/base-mainnet/bootnodes.txt", "fixtures/base-mainnet/bootnodes.txt"),
    ("fixtures/base-sepolia/genesis.json.gz", "fixtures/base-sepolia/genesis.json.gz"),
    ("fixtures/base-sepolia/bootnodes.txt", "fixtures/base-sepolia/bootnodes.txt"),
    ("LICENSE-APACHE", "LICENSE-APACHE"),
    ("LICENSE-MIT", "LICENSE-MIT"),
    ("THIRD_PARTY.md", "THIRD_PARTY.md"),
]
FRONT = "QUICKSTART.md"
EXECUTABLE = ("sidewinder",)
STRIP = {"debuginfo": "-C strip=debuginfo", "symbols": "-C strip=symbols", "none": ""}
USAGE = """Builds the node for x86-64-v3, for x86-64-v4 and for v4 with IFMA, VBMI, VBMI2, ADX and SHA, and writes OUT/sidewinder-<commit>-linux-x86-64.tar.gz and OUT/SHA256SUMS.
The archive unpacks to one directory that runs without Rust: ./sidewinder check, ./sidewinder run.
Two packs of one commit with one toolchain give the same bytes: names sorted, times set to the commit's, owner 0,
source paths in the binaries rewritten to start at sidewinder/."""


def git(*arguments):
    return subprocess.run(["git", "-C", root] + list(arguments), stdout=subprocess.PIPE, text=True, check=True).stdout.strip()


def commit():
    name = git("rev-parse", "--short=10", "HEAD")
    if git("status", "--porcelain", "--untracked-files=no"):
        name += "-dirty"
    return name, int(git("show", "-s", "--format=%ct", "HEAD"))


def glibc_needed(data):
    found = [(int(major), int(minor)) for major, minor in re.findall(rb"GLIBC_(\d+)\.(\d+)", data)]
    if not found:
        return None
    return "%d.%d" % max(found)


def build(level, work, strip):
    import run
    place = os.path.join(work, level)
    os.makedirs(place, exist_ok=True)
    home = os.path.expanduser("~")
    flags = ["--remap-path-prefix=%s=home" % home] if home and home != "/" else []
    flags += ["--remap-path-prefix=%s=sidewinder" % root, "--remap-path-prefix=%s=build" % os.path.join(place, "build"), STRIP[strip], packed.RUSTC[level][1]]
    os.environ["SW_TARGET_CPU"] = packed.RUSTC[level][0]
    os.environ["SW_NODE_RUSTFLAGS"] = " ".join(flag for flag in flags if flag)
    sys.stdout.write("building the node for %s\n" % level)
    sys.stdout.flush()
    return run.build(place)


def toolchain():
    env = dict(os.environ)
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    try:
        return subprocess.run(["rustc", "--version"], stdout=subprocess.PIPE, text=True, env=env).stdout.strip()
    except OSError:
        return ""


def gather(binaries, name, rustc):
    files = {}
    for source, target in PLAIN + [(path, path) for path in git("ls-files", "--", "docs").splitlines() if path.endswith(".md")]:
        with open(os.path.join(root, source), "rb") as handle:
            files[target] = (handle.read(), 0o755 if target in EXECUTABLE else 0o644)
    files[FRONT] = (re.sub(rb"\]\((?![a-z]+:|#|docs/)([^)]+\.md)", rb"](docs/\1", files.pop("docs/" + FRONT)[0]), 0o644)
    release = {"commit": name, "rustc": rustc, "binaries": {}}
    for level in sorted(binaries):
        with open(binaries[level], "rb") as handle:
            data = handle.read()
        needed = glibc_needed(data)
        if needed is None:
            sys.exit("pack: %s names no GLIBC_ version, so what it needs cannot be recorded" % binaries[level])
        path = "bin/node-%s" % level
        files[path] = (data, 0o755)
        release["binaries"][level] = {"path": path, "glibc": needed, "sha256": hashlib.sha256(data).hexdigest()}
    release["glibc"] = "%d.%d" % max(packed.version(entry["glibc"]) for entry in release["binaries"].values())
    files["/".join(packed.MANIFEST)] = ((json.dumps(release, indent=1, sort_keys=True) + "\n").encode(), 0o644)
    sums = "".join("%s  %s\n" % (hashlib.sha256(files[path][0]).hexdigest(), path) for path in sorted(files))
    files["SHA256SUMS"] = (sums.encode(), 0o644)
    return files, release


def archive(files, top, stamp):
    raw = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=raw, mode="wb", compresslevel=9, mtime=0) as packed_stream:
        with tarfile.open(fileobj=packed_stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            directories = {top}
            for path in files:
                parts = path.split("/")[:-1]
                for depth in range(1, len(parts) + 1):
                    directories.add(top + "/" + "/".join(parts[:depth]))
            entries = [(directory, None, 0o755) for directory in directories] + [(top + "/" + path, data, mode) for path, (data, mode) in files.items()]
            for path, data, mode in sorted(entries, key=lambda entry: entry[0]):
                info = tarfile.TarInfo(path)
                info.mtime = stamp
                info.mode = mode
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                if data is None:
                    info.type = tarfile.DIRTYPE
                    tar.addfile(info)
                else:
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
    return raw.getvalue()


def main(argv):
    parser = argparse.ArgumentParser(prog="tools/release/pack.py", description=USAGE, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    parser.add_argument("--out", default=os.path.join(root, "target", "release"), help="where the archive and SHA256SUMS go (default target/release)")
    parser.add_argument("--work", default=os.environ.get("SW_PACK_DIR", os.path.join(root, "target", "pack")), help="cargo's build directory (default target/pack)")
    parser.add_argument("--strip", default="debuginfo", choices=sorted(STRIP), help="what the linker removes (default debuginfo: line tables go, function names stay for backtraces)")
    parser.add_argument("--binary", action="append", default=[], metavar="LEVEL=FILE", help="take this node binary for LEVEL instead of building it")
    args = parser.parse_args(argv)
    given = dict(item.split("=", 1) for item in args.binary)
    unknown = sorted(set(given) - set(packed.LEVELS))
    if unknown:
        sys.exit("pack: no such level %s; the levels are %s" % (", ".join(unknown), ", ".join(packed.LEVELS)))
    import run
    for release in run.profiled_releases()[-1:]:
        os.environ.setdefault("RUSTUP_TOOLCHAIN", release)
    name, stamp = commit()
    if name.endswith("-dirty"):
        sys.stderr.write("pack: tracked files differ from the commit; the archive is named -dirty and is not a release\n")
    binaries = {level: given.get(level) or build(level, args.work, args.strip) for level in packed.LEVELS}
    files, release = gather(binaries, name, toolchain())
    top = "sidewinder-%s-linux-x86-64" % name
    data = archive(files, top, stamp)
    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(args.out, top + ".tar.gz")
    with open(path, "wb") as handle:
        handle.write(data)
    with open(os.path.join(args.out, "SHA256SUMS"), "w") as handle:
        handle.write("%s  %s\n" % (hashlib.sha256(data).hexdigest(), top + ".tar.gz"))
    for level in sorted(release["binaries"]):
        entry = release["binaries"][level]
        print("%-10s %6.1f MB  needs glibc %s" % (level, len(files[entry["path"]][0]) / 1e6, entry["glibc"]))
    print("%s  %.1f MB, %d files" % (path, len(data) / 1e6, len(files)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
