import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import clauses

here = os.path.dirname(os.path.abspath(__file__))
crates_dir = os.path.join(os.path.dirname(os.path.dirname(here)), "crates")
work = os.environ.get("SW_FORKCHOICE_DIR", "/tmp/sw-forkchoice")
NAMES = ["forkchoice", "keyed"]


def write(path, lines):
    text = "\n".join(lines) + "\n"
    if not os.path.exists(path) or open(path).read() != text:
        open(path, "w").write(text)


def prepare():
    for name in NAMES:
        os.makedirs(os.path.join(work, name), exist_ok=True)
        lines = ["[package]", f'name = "{name}"', 'version = "0.0.0"', 'edition = "2024"', "",
                 "[lib]", f'path = "{clauses.root(name, work, crates_dir)}"', "", "[dependencies]"]
        lines += ['keyed = { path = "../keyed" }'] if name == "forkchoice" else []
        write(os.path.join(work, name, "Cargo.toml"), lines + ["", "[lints.rust]", 'unexpected_cfgs = "allow"'])
    os.makedirs(os.path.join(work, "forkchoice_driver"), exist_ok=True)
    write(os.path.join(work, "forkchoice_driver", "Cargo.toml"),
          ["[package]", 'name = "forkchoice_driver"', 'version = "0.0.0"', 'edition = "2024"', "",
           "[[bin]]", 'name = "forkchoice_driver"', f'path = "{os.path.join(here, "driver.rs")}"', "",
           "[dependencies]", 'forkchoice = { path = "../forkchoice" }'])
    write(os.path.join(work, "Cargo.toml"), ["[workspace]", 'resolver = "2"', 'members = ["forkchoice", "keyed", "forkchoice_driver"]', "",
                                             "[profile.release]", "opt-level = 3", "overflow-checks = true", "debug = 1"])
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env.setdefault("RUSTFLAGS", "-C target-cpu=native -A warnings")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    return env


def build():
    if subprocess.run(["cargo", "build", "-q", "--release", "-p", "forkchoice_driver"], cwd=work, env=prepare()).returncode != 0:
        sys.exit("forkchoice: driver build failed")
    return os.path.join(work, "target", "release", "forkchoice_driver")


def histories(rounds):
    env = dict(prepare(), FORKCHOICE_ROUNDS=rounds)
    return subprocess.run(["cargo", "test", "-q", "--release", "-p", "forkchoice", "--lib", "histories"], cwd=work, env=env).returncode


if __name__ == "__main__":
    if sys.argv[1:2] == ["histories"]:
        sys.exit(histories(sys.argv[2] if len(sys.argv) > 2 else "1"))
    driver = build()
    if "--build-only" in sys.argv[1:]:
        print(driver)
    else:
        sys.exit(subprocess.run([driver] + sys.argv[1:]).returncode)
