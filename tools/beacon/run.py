import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import clauses

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))
crates_dir = os.path.join(root, "crates")
work = os.environ.get("SW_BEACON_DIR", "/tmp/sw-beacon")
DIRECT = ["beacon", "beaconnet", "beaconservice", "beaconwire", "clnet", "gossipsub", "lightclient", "discv5", "keyed", "kzg", "multiaddr", "snappy", "sys"]


def deps_of(name):
    import re
    text = open(os.path.join(crates_dir, name, "BUILD.bazel")).read()
    return sorted(set(re.findall(r'"//crates/([a-z0-9_]+)"', text)))


def closure(name, seen):
    if name not in seen:
        seen.add(name)
        for dep in deps_of(name):
            closure(dep, seen)


def write(path, lines):
    text = "\n".join(lines) + "\n"
    if not os.path.exists(path) or open(path).read() != text:
        open(path, "w").write(text)


def build():
    names = set()
    for name in DIRECT:
        closure(name, names)
    for name in sorted(names):
        os.makedirs(os.path.join(work, name), exist_ok=True)
        lines = ["[package]", f'name = "{name}"', 'version = "0.0.0"', 'edition = "2024"', "",
                 "[lib]", f'path = "{clauses.root(name, work, crates_dir)}"', "", "[dependencies]"]
        lines += [f'{dep} = {{ path = "../{dep}" }}' for dep in deps_of(name)]
        write(os.path.join(work, name, "Cargo.toml"), lines + ["", "[lints.rust]", 'unexpected_cfgs = "allow"'])
    os.makedirs(os.path.join(work, "beacon_driver"), exist_ok=True)
    lines = ["[package]", 'name = "beacon_driver"', 'version = "0.0.0"', 'edition = "2024"', "",
             "[[bin]]", 'name = "beacon_driver"', f'path = "{os.path.join(here, "driver.rs")}"', "", "[dependencies]"]
    write(os.path.join(work, "beacon_driver", "Cargo.toml"), lines + [f'{dep} = {{ path = "../{dep}" }}' for dep in DIRECT])
    members = ", ".join(f'"{name}"' for name in sorted(names) + ["beacon_driver"])
    write(os.path.join(work, "Cargo.toml"), ["[workspace]", 'resolver = "2"', f"members = [{members}]", "",
                                             "[profile.release]", "opt-level = 3", "overflow-checks = true", "debug = 1"])
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env.setdefault("RUSTFLAGS", "-C target-cpu=native -A warnings")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    if subprocess.run(["cargo", "build", "-q", "--release", "-p", "beacon_driver"], cwd=work, env=env).returncode != 0:
        sys.exit("beacon: driver build failed")
    return os.path.join(work, "target", "release", "beacon_driver")


if __name__ == "__main__":
    driver = build()
    if len(sys.argv) > 1:
        sys.exit(subprocess.run([driver] + sys.argv[1:]).returncode)
    print(driver)
