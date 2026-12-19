import os
import re
import subprocess
import sys

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
work = os.environ.get("SW_RUSTC_DIR", "/tmp/sw-rustc-gate")
crates_dir = os.path.join(root, "crates")


def deps_of(name):
    text = open(os.path.join(crates_dir, name, "BUILD.bazel")).read()
    return sorted(set(re.findall(r'"//crates/([a-z0-9_]+)"', text)))


def rust_crates():
    out = []
    for name in sorted(os.listdir(crates_dir)):
        lib = os.path.join(crates_dir, name, "src", "lib.rs")
        if os.path.exists(lib) and os.path.exists(os.path.join(crates_dir, name, "BUILD.bazel")):
            out.append(name)
    return out


def main():
    selected = sys.argv[1:] or rust_crates()
    names = rust_crates()
    os.makedirs(work, exist_ok=True)
    members = []
    for name in names:
        d = os.path.join(work, name)
        os.makedirs(d, exist_ok=True)
        lines = [
            "[package]",
            f'name = "{name}"',
            'version = "0.0.0"',
            'edition = "2024"',
            "",
            "[lib]",
            f'path = "{os.path.join(crates_dir, name, "src", "lib.rs")}"',
            "",
            "[dependencies]",
        ]
        for dep in deps_of(name):
            lines.append(f'{dep} = {{ path = "../{dep}" }}')
        lines += ["", "[lints.rust]", 'unexpected_cfgs = "allow"']
        open(os.path.join(d, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
        members.append(name)
    ws = ["[workspace]", 'resolver = "2"', "members = [" + ", ".join(f'"{m}"' for m in members) + "]", "",
          "[profile.test]", "opt-level = 1", ""]
    open(os.path.join(work, "Cargo.toml"), "w").write("\n".join(ws))
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    failed = []
    for name in selected:
        for mode in ([], ["--release"]):
            run_env = dict(env)
            if mode:
                run_env["RUSTFLAGS"] = "-C target-cpu=native"
            r = subprocess.run(["cargo", "test", "-q", "-p", name] + mode, cwd=work, env=run_env)
            if r.returncode != 0:
                failed.append(f"{name}{' release' if mode else ''}")
    if failed:
        print("rustc_check FAILED: " + ", ".join(failed))
        sys.exit(1)
    print(f"rustc_check ok: {len(selected)} crates")


if __name__ == "__main__":
    main()
