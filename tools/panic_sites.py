"""Counts the places in the node program (tools/node) where a panic is possible, file by file, and compares them with tools/node/panic_sites.txt.

The crates are proved by Rattle; the node program is not, so clippy looks for indexing, unwrap, expect, panics and the methods of tools/clippy.toml.
A file that is not in the list must have none. A count may only fall: `python3 -I tools/panic_sites.py --write` writes the list after a clean-up.
Needs the workspace that tools/rustc_check.py leaves in SW_RUSTC_DIR, and a toolchain with clippy (SW_CLIPPY_TOOLCHAIN names one)."""
import collections, json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.environ.get("SW_RUSTC_DIR", os.path.join(ROOT, "target", "rustc"))
LIST = os.path.join(ROOT, "tools", "node", "panic_sites.txt")
LINTS = ["indexing_slicing", "unwrap_used", "expect_used", "panic", "unreachable", "todo", "unimplemented", "string_slice", "disallowed_methods"]


def toolchain():
    named = os.environ.get("SW_CLIPPY_TOOLCHAIN")
    if named:
        return named
    home = os.path.join(os.environ.get("RUSTUP_HOME", os.path.expanduser("~/.rustup")), "toolchains")
    held = [name for name in sorted(os.listdir(home)) if os.path.exists(os.path.join(home, name, "bin", "cargo-clippy"))] if os.path.isdir(home) else []
    whole = [name for name in held if name[0].isdigit()]
    newest = sorted(whole, key=lambda name: [int(part) for part in name.split("-")[0].split(".")])
    return next((name for name in held if name.startswith("stable")), newest[-1] if newest else None)


def counted(chain):
    env = dict(os.environ, RUSTUP_TOOLCHAIN=chain, CLIPPY_CONF_DIR=os.path.join(ROOT, "tools"), CARGO_TARGET_DIR=os.path.join(WORK, "clippy"))
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    manifest = os.path.join(WORK, "tool_node", "Cargo.toml")
    os.utime(manifest)
    command = ["cargo", "clippy", "--release", "--no-deps", "-p", "tool_node", "--message-format=json", "--", "-A", "clippy::all"]
    for lint in LINTS:
        command += ["-D", "clippy::" + lint]
    run = subprocess.run(command, cwd=WORK, env=env, capture_output=True, text=True)
    sites = set()
    for line in run.stdout.splitlines():
        entry = json.loads(line)
        if entry.get("reason") != "compiler-message" or entry["target"]["name"] != "tool_node":
            continue
        message = entry["message"]
        code = (message.get("code") or {}).get("code", "")
        if message["level"] == "error" and not code.startswith("clippy::"):
            sys.exit("panic_sites: " + message["message"])
        for span in message["spans"]:
            if span["is_primary"] and code.startswith("clippy::"):
                sites.add((os.path.basename(span["file_name"]), span["line_start"], span["column_start"], code, span["text"][0]["text"].strip() if span["text"] else ""))
    if not sites:
        sys.exit("panic_sites: clippy found nothing at all\n" + run.stderr[-2000:])
    return sites


def main():
    chain = toolchain()
    if chain is None:
        print("panic_sites: no toolchain with clippy, not checked")
        return
    sites = counted(chain)
    counts = collections.Counter(site[0] for site in sites)
    if sys.argv[1:] == ["--write"]:
        open(LIST, "w").write("".join(f"{name} {count}\n" for name, count in sorted(counts.items())))
    elif sys.argv[1:]:
        for site in sorted(site for site in sites if site[0] in sys.argv[1:]):
            print(*site, sep="\t")
        return
    allowed = {name: int(count) for name, count in (line.split() for line in open(LIST))}
    worse = {name: count for name, count in sorted(counts.items()) if count > allowed.get(name, 0)}
    for name, count in worse.items():
        print(f"tools/node/{name}: {count} places can panic, {allowed.get(name, 0)} allowed")
        for site in sorted(site for site in sites if site[0] == name)[:40]:
            print("  ", *site[1:], sep="\t")
    if worse:
        sys.exit(1)
    better = [name for name in allowed if counts.get(name, 0) < allowed[name]]
    print(f"panic_sites: {sum(counts.values())} places in {len(counts)} files of the node" + (f"; fewer than the list says in {' '.join(better)}" if better else ""))


main()
