import os
import re
import subprocess
import sys

import clauses

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CRATES = os.path.join(ROOT, "crates")
CHECKED = ("opt-level = 3", "overflow-checks = true", "debug = 1")
WHOLE = ("opt-level = 3", "debug = 1", "codegen-units = 1", 'panic = "abort"')


def read(path):
    with open(path) as handle:
        return handle.read()


def put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not os.path.exists(path) or read(path) != text:
        with open(path, "w") as handle:
            handle.write(text)


def crates():
    return sorted(name for name in os.listdir(CRATES) if any(os.path.exists(os.path.join(CRATES, name, "src", lib)) for lib in ("lib.rs", "lib.rt")))


def deps_of(name):
    return sorted(set(re.findall(r'"//crates/([a-z0-9_]+)"', read(os.path.join(CRATES, name, "BUILD.bazel")))))


def closure(names):
    seen, todo = set(), list(names)
    while todo:
        name = todo.pop()
        if name not in seen:
            seen.add(name)
            todo += deps_of(name)
    return sorted(seen)


def used_by(driver):
    folder = os.path.dirname(driver)
    text = "\n".join(read(os.path.join(folder, name)) for name in os.listdir(folder) if name.endswith(".rs"))
    text += "\n".join(read(os.path.join(folder, borrowed)) for borrowed in re.findall(r'#\[path = "(\.\./[^"]+)"\]', text))
    return sorted(set(re.findall(r"\b([a-z0-9_]+)(?=::)", text)) & set(crates()))


def manifest(work, name, kind, path, deps, lints='unexpected_cfgs = "allow"'):
    lines = ["[package]", f'name = "{name}"', 'version = "0.0.0"', 'edition = "2024"', "", kind, f'name = "{name}"', f'path = "{path}"', "", "[dependencies]"]
    lines += [f'{dep} = {{ path = "../{dep}" }}' for dep in deps]
    put(os.path.join(work, name, "Cargo.toml"), "\n".join(lines + ["", "[lints.rust]", lints, "", "[lints.cargo]", 'unused_dependencies = "allow"', ""]))


def write(work, drivers, profile, libraries=(), names=()):
    libraries = dict(libraries)
    needed = {name: used_by(path) for name, path in drivers.items()}
    names = closure(set(names).union(*needed.values()))
    for name in names:
        manifest(work, name, "[lib]", clauses.root(name, work, CRATES), deps_of(name))
    for name, path in libraries.items():
        manifest(work, name, "[lib]", path, [])
    for name, path in drivers.items():
        manifest(work, name, "[[bin]]", path, needed[name] + [name for name in libraries if f"{name}::" in read(path)], 'warnings = "allow"')
    members = ", ".join(f'"{name}"' for name in [*names, *libraries, *drivers])
    put(os.path.join(work, "Cargo.toml"), "\n".join(["[workspace]", 'resolver = "2"', f"members = [{members}]", ""] + list(profile) + [""]))


def toolchain():
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env.setdefault("RUSTFLAGS", f"-C target-cpu={os.environ.get('SW_TARGET_CPU', 'native')} -A warnings")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    return env


def build(work, drivers, profile=CHECKED, env=None):
    write(work, drivers, ["[profile.release]", *profile])
    packages = [word for name in drivers for word in ("-p", name)]
    if subprocess.run(["cargo", "build", "-q", "--release", *packages], cwd=work, env=env or toolchain()).returncode != 0:
        sys.exit(f"{', '.join(drivers)}: build failed")
    return [os.path.join(work, "target", "release", name) for name in drivers]
