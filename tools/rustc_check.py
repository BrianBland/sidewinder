import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import workspace

work = os.environ.get("SW_RUSTC_DIR", "/tmp/sw-rustc-gate")
tools_dir = os.path.join(workspace.ROOT, "tools")
PASSES = {"debug": [], "release": ["--release"]}


def tested(driver):
    folder = os.path.dirname(driver)
    return any("#[test]" in workspace.read(os.path.join(folder, name)) for name in os.listdir(folder) if name.endswith(".rs"))


def main():
    env = workspace.toolchain()
    plain = {name: value for name, value in env.items() if name != "RUSTFLAGS"}
    drivers = {f"tool_{tool}": os.path.join(tools_dir, tool, "driver.rs") for tool in sorted(os.listdir(tools_dir))}
    drivers = {} if sys.argv[1:] else {name: path for name, path in drivers.items() if os.path.exists(path)}
    libraries = {"fuzz_engine": os.path.join(tools_dir, "fuzz", "engine.rs")} if drivers else {}
    workspace.write(work, drivers, ["[profile.test]", "opt-level = 1"], libraries, workspace.crates())
    failed = []
    for name in (name for name, path in drivers.items() if tested(path)):
        if subprocess.run(["cargo", "test", "-q", "-p", name], cwd=work, env=plain).returncode != 0:
            failed.append(name)
    if drivers and subprocess.run(["cargo", "check", "-q", "--bins"], cwd=work, env=plain).returncode != 0:
        failed.append("tools")
    passes = os.environ.get("SW_RUSTC_PASSES", "debug,release").split(",")
    selected = sys.argv[1:] or workspace.crates()
    for name in selected:
        for label in passes:
            if subprocess.run(["cargo", "test", "-q", "-p", name, *PASSES[label]], cwd=work, env=env if label == "release" else plain).returncode != 0:
                failed.append(f"{name} {label}")
    if failed:
        sys.exit("rustc_check FAILED: " + ", ".join(failed))
    print(f"rustc_check ok: {len(selected)} crates, {len(drivers)} tools")


if __name__ == "__main__":
    main()
