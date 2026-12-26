import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import clauses

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
work = os.environ.get("SW_RUSTC_DIR", "/tmp/sw-rustc-gate")
crates_dir = os.path.join(root, "crates")
tools_dir = os.path.join(root, "tools")


def deps_of(name):
    text = open(os.path.join(crates_dir, name, "BUILD.bazel")).read()
    return sorted(set(re.findall(r'"//crates/([a-z0-9_]+)"', text)))


def rust_crates():
    out = []
    for name in sorted(os.listdir(crates_dir)):
        source = os.path.join(crates_dir, name, "src")
        if any(os.path.exists(os.path.join(source, lib)) for lib in ("lib.rs", "lib.rt")) and os.path.exists(os.path.join(crates_dir, name, "BUILD.bazel")):
            out.append(name)
    return out


def write_tools(names):
    out = []
    for tool in sorted(os.listdir(tools_dir)):
        driver = os.path.join(tools_dir, tool, "driver.rs")
        if not os.path.exists(driver):
            continue
        name = f"tool_{tool}"
        d = os.path.join(work, name)
        os.makedirs(d, exist_ok=True)
        lines = ["[package]", f'name = "{name}"', 'version = "0.0.0"', 'edition = "2024"', "",
                 "[[bin]]", f'name = "{name}"', f'path = "{driver}"', "", "[dependencies]"]
        lines += [f'{dep} = {{ path = "../{dep}" }}' for dep in names + (["fuzz_engine"] if tool == "fuzz" else [])]
        lines += ["", "[lints.rust]", 'warnings = "allow"']
        open(os.path.join(d, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
        out.append(name)
    return out


def write_fuzz_engine():
    d = os.path.join(work, "fuzz_engine")
    os.makedirs(d, exist_ok=True)
    lines = ["[package]", 'name = "fuzz_engine"', 'version = "0.0.0"', 'edition = "2024"', "",
             "[lib]", f'path = "{os.path.join(tools_dir, "fuzz", "engine.rs")}"', "", "[lints.rust]", 'warnings = "allow"']
    open(os.path.join(d, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    return ["fuzz_engine"]


def tested(tool):
    d = os.path.join(tools_dir, tool.removeprefix("tool_"))
    return any("#[test]" in open(os.path.join(d, name)).read() for name in os.listdir(d) if name.endswith(".rs"))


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
            f'path = "{clauses.root(name, work, crates_dir)}"',
            "",
            "[dependencies]",
        ]
        for dep in deps_of(name):
            lines.append(f'{dep} = {{ path = "../{dep}" }}')
        lines += ["", "[lints.rust]", 'unexpected_cfgs = "allow"']
        open(os.path.join(d, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
        members.append(name)
    tools = [] if sys.argv[1:] else write_tools(names)
    members += tools + (write_fuzz_engine() if tools else [])
    ws = ["[workspace]", 'resolver = "2"', "members = [" + ", ".join(f'"{m}"' for m in members) + "]", "",
          "[profile.test]", "opt-level = 1", ""]
    open(os.path.join(work, "Cargo.toml"), "w").write("\n".join(ws))
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    failed = []
    for tool in filter(tested, tools):
        if subprocess.run(["cargo", "test", "-q", "-p", tool], cwd=work, env=env).returncode != 0:
            failed.append(tool)
    if tools and subprocess.run(["cargo", "check", "-q", "--bins"], cwd=work, env=env).returncode != 0:
        failed.append("tools")
    cpu = os.environ.get("SW_TARGET_CPU", "native")
    passes = os.environ.get("SW_RUSTC_PASSES", "debug,release").split(",")
    modes = [mode for label, mode in (("debug", []), ("release", ["--release"])) if label in passes]
    if not modes:
        sys.exit("rustc_check: SW_RUSTC_PASSES names neither debug nor release")
    for name in selected:
        for mode in modes:
            run_env = dict(env)
            if mode:
                run_env["RUSTFLAGS"] = "-C target-cpu=" + cpu
            r = subprocess.run(["cargo", "test", "-q", "-p", name] + mode, cwd=work, env=run_env)
            if r.returncode != 0:
                failed.append(f"{name}{' release' if mode else ''}")
    if failed:
        print("rustc_check FAILED: " + ", ".join(failed))
        sys.exit(1)
    print(f"rustc_check ok: {len(selected)} crates, {len(tools)} tools")


if __name__ == "__main__":
    main()
