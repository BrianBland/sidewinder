import gzip
import hashlib
import os
import subprocess
import sys

sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(here))
import workspace

WORK = os.environ.get("SW_NODE_DIR", os.path.join(workspace.ROOT, "target", "node"))
LARGE_PAGES = "-Clink-arg=-Wl,-z,max-page-size=0x200000,-z,separate-loadable-segments"


def said(*command):
    return subprocess.run(command, env=workspace.toolchain(), stdout=subprocess.PIPE, text=True).stdout.strip()


def profile_for(release):
    wanted = os.environ.get("SW_NODE_PROFILE", os.path.join(here, "profile", f"rustc-{release}.profdata.gz"))
    return wanted if os.path.isfile(wanted) else ""


def unpacked(profile, folder):
    with (gzip.open if profile.endswith(".gz") else open)(profile, "rb") as handle:
        counts = handle.read()
    plain = os.path.join(os.path.abspath(folder), f"node-{hashlib.sha256(counts).hexdigest()[:12]}.profdata")
    if not os.path.exists(plain):
        os.makedirs(folder, exist_ok=True)
        with open(plain + ".new", "wb") as handle:
            handle.write(counts)
        os.replace(plain + ".new", plain)
    return plain


def build(work=WORK, extra=()):
    folder = os.path.join(work, "build")
    flags = ["-Ctarget-cpu=" + os.environ.get("SW_TARGET_CPU", "native"), "-Awarnings", LARGE_PAGES, *os.environ.get("SW_NODE_RUSTFLAGS", "").split(), *extra]
    release = said("rustc", "--version").split()[1]
    profile = "" if extra else profile_for(release)
    if profile:
        flags.append("-Cprofile-use=" + unpacked(profile, folder))
    elif not extra:
        print(f"rustc {release} has no profile in tools/node/profile, so the node will be slower than with a rustc that has one", file=sys.stderr)
    commit = said("git", "-C", workspace.ROOT, "describe", "--always", "--dirty", "--exclude", "*", "--abbrev=12") or "unknown"
    env = dict(workspace.toolchain(), CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags), SW_BUILD_COMMIT=commit, RUSTC_WRAPPER=os.path.join(here, "named.sh"))
    return workspace.build(folder, {"node_driver": os.path.join(here, "driver.rs")}, (*workspace.WHOLE, 'lto = "fat"'), env)[0]


if __name__ == "__main__":
    print(build())
