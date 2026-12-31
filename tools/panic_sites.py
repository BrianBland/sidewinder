"""Counts possible panic sites in the node and unproved store code, file by file, and silent defaults across the store.

A file missing from its allowance has none. Use --write to lower existing allowances.
Needs the workspace left by tools/rustc_check.py in SW_RUSTC_DIR and a toolchain with clippy
(which SW_CLIPPY_TOOLCHAIN can select)."""
import bisect, collections, glob, json, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.environ.get("SW_RUSTC_DIR", os.path.join(ROOT, "target", "rustc"))
STORE = ("coil", "rootd", "uring", "sysraw", "import", "follow", "granary")
PROVED_STORE = ("roots", "record", "page", "pagemap")
TARGETS = ("tool_node", *STORE)
NODE_PREFIX = "tools/node/"
LISTS = {"node": os.path.join(ROOT, "tools", "node", "panic_sites.txt"),
         "store": os.path.join(ROOT, "tools", "store_panic_sites.txt")}
SILENT_CRATES = (*STORE, *PROVED_STORE)
SILENT_LIST = os.path.join(ROOT, "tools", "store_silent_sites.txt")
SILENT_PATTERNS = (
    ("else_return", re.compile(r"\belse\s*\{\s*return\b(?!\s+Err\b)[^}]*\}")),
    ("else_continue", re.compile(r"\belse\s*\{\s*continue\s*;?\s*\}")),
    ("else_break", re.compile(r"\belse\s*\{\s*break\b[^}]*\}")),
    ("unwrap_or", re.compile(r"\bunwrap_or(?:_default|_else)?\s*\(")),
    ("map_or", re.compile(r"\bmap_or(?:_else)?\s*\(")),
    ("let_discard", re.compile(r"\blet\s+_\s*=")),
    ("none_arm", re.compile(r"\bNone\s*=>\s*(?!return\s+Err\b|Err\s*\(|(?:self\.)?(?:[a-z_]+\.)*(?:fault\.trip|trip_fault)\b|\{\s*(?:self\.)?(?:[a-z_]+\.)*(?:fault\.trip|trip_fault)\b)(?:\{\s*(?:return\b(?!\s+Err\b)|continue\b|break\b)|&\[\s*\]|&mut\s*\[\s*\]|0(?:[uif](?:8|16|32|64|128|size))?\b|false\b|true\b|return\b(?!\s+Err\b)|continue\b|break\b|\(\s*\)|\"\"|Vec::new\(\)|Place::new\(|EMPTY_|ZERO_|None\b|Ok\s*\(|usize::MAX\b|u\d+::MAX\b)")),
    ("err_arm", re.compile(r"\bErr\s*\(\s*_\s*\)\s*=>\s*(?!return\s+Err\b|Err\s*\(|(?:self\.)?(?:[a-z_]+\.)*(?:fault\.trip|trip_fault)\b|\{\s*(?:self\.)?(?:[a-z_]+\.)*(?:fault\.trip|trip_fault)\b)")),
    ("dot_min", re.compile(r"\.min\s*\(")),
)
IF_LET_GET = re.compile(r"\bif\s+let\s+Some\s*\([^)]*\)\s*=\s*[^;{]*\.get(?:_mut)?\s*\(")
ELSE_AFTER = re.compile(r"\s*else\b")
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
    command = ["cargo", "clippy", "--release", "--no-deps", "--message-format=json"]
    for target in TARGETS:
        command += ["-p", target]
    command += ["--", "-A", "clippy::all"]
    for lint in LINTS:
        command += ["--force-warn", "clippy::" + lint]
    run = subprocess.run(command, cwd=WORK, env=env, capture_output=True, text=True)
    if run.returncode != 0:
        for line in run.stdout.splitlines():
            entry = json.loads(line)
            if entry.get("reason") == "compiler-message" and entry["message"]["level"] == "error":
                print(entry["message"]["rendered"] or entry["message"]["message"], file=sys.stderr)
        sys.exit("panic_sites: clippy failed\n" + run.stderr[-2000:])
    sites = set()
    for line in run.stdout.splitlines():
        entry = json.loads(line)
        if entry.get("reason") != "compiler-message" or entry["target"]["name"] not in TARGETS:
            continue
        message = entry["message"]
        code = (message.get("code") or {}).get("code", "")
        if code not in {"clippy::" + lint for lint in LINTS}:
            continue
        for span in message["spans"]:
            if span["is_primary"]:
                source = os.path.relpath(os.path.join(WORK, span["file_name"]), ROOT)
                if not source.startswith(("crates/", NODE_PREFIX)):
                    sys.exit("panic_sites: unexpected source path " + source)
                sites.add((source, span["line_start"], span["column_start"], code, span["text"][0]["text"].strip() if span["text"] else ""))
    return sites


def has_else_after_block(text, start):
    brace = text.find("{", start)
    if brace < 0:
        return False
    depth = 0
    i = brace
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return bool(ELSE_AFTER.match(text, i + 1))
        i += 1
    return False


def counted_silent():
    sites = set()
    for crate in SILENT_CRATES:
        paths = sorted(glob.glob(os.path.join(ROOT, "crates", crate, "src", "*.rs")) + glob.glob(os.path.join(ROOT, "crates", crate, "src", "*.rt")))
        for path in paths:
            base = os.path.basename(path)
            if base == "tests.rs" or base == "vectors.rs" or base.endswith("_tests.rs"):
                continue
            source = os.path.relpath(path, ROOT)
            with open(path) as handle:
                text = handle.read()
            lines = text.splitlines()
            starts = [0]
            for line in text.splitlines(True):
                starts.append(starts[-1] + len(line))
            for kind, pattern in SILENT_PATTERNS:
                for match in pattern.finditer(text):
                    pos = match.start()
                    idx = bisect.bisect_right(starts, pos) - 1
                    col = pos - starts[idx] + 1
                    snippet = lines[idx].strip() if idx < len(lines) else ""
                    sites.add((source, idx + 1, col, "silent::" + kind, snippet))
            for match in IF_LET_GET.finditer(text):
                if has_else_after_block(text, match.end()):
                    continue
                pos = match.start()
                idx = bisect.bisect_right(starts, pos) - 1
                col = pos - starts[idx] + 1
                snippet = lines[idx].strip() if idx < len(lines) else ""
                sites.add((source, idx + 1, col, "silent::if_let_get", snippet))
    return sites


def main():
    silent_sites = counted_silent()
    silent_counts = collections.Counter(site[0] for site in silent_sites)
    write = sys.argv[1:] == ["--write"]
    chain = toolchain()
    if chain is None:
        print("panic_sites: no toolchain with clippy, not checked")
        sites = set()
    else:
        sites = counted(chain)
    counts = collections.Counter(site[0] for site in sites)
    if sys.argv[1:] and not write:
        for site in sorted(sites | silent_sites):
            if site[0] in sys.argv[1:] or os.path.basename(site[0]) in sys.argv[1:]:
                print(*site, sep="\t")
        return

    amounts = {}
    refused = False
    if chain is not None:
        for group, filename in LISTS.items():
            prefix = NODE_PREFIX if group == "node" else ""
            allowed = {prefix + name: int(count) for name, count in (line.split() for line in open(filename))}
            current = {name: count for name, count in counts.items() if name.startswith(NODE_PREFIX) == (group == "node")}
            amounts[group] = current
            for name, count in sorted(current.items()):
                if count > allowed.get(name, 0):
                    refused = True
                    print(f"{name}: {count} places can panic, {allowed.get(name, 0)} allowed")
                    for site in sorted(site for site in sites if site[0] == name)[:40]:
                        print("  ", *site[1:], sep="\t")
    allowed_silent = {name: int(count) for name, count in (line.split() for line in open(SILENT_LIST))} if os.path.exists(SILENT_LIST) else {}
    for name, count in sorted(silent_counts.items()):
        if count > allowed_silent.get(name, 0):
            refused = True
            print(f"{name}: {count} silent-default places, {allowed_silent.get(name, 0)} allowed")
            for site in sorted(site for site in silent_sites if site[0] == name)[:40]:
                print("  ", *site[1:], sep="\t")
    if refused:
        sys.exit(1)
    if chain is not None:
        for group, filename in LISTS.items():
            current = amounts[group]
            prefix = NODE_PREFIX if group == "node" else ""
            if write:
                with open(filename, "w") as allowance:
                    allowance.writelines(f"{name.removeprefix(prefix)} {count}\n" for name, count in sorted(current.items()))
            print(f"panic_sites: {sum(current.values())} places in {len(current)} files of the {group}")
    if write:
        with open(SILENT_LIST, "w") as allowance:
            allowance.writelines(f"{name} {count}\n" for name, count in sorted(silent_counts.items()))
    print(f"panic_sites: {sum(silent_counts.values())} silent-default places in {len(silent_counts)} files of the store")


main()
