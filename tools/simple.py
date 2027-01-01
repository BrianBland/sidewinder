"""Keeps the code small: counts lines, branches and the findings of strict lints per crate, and refuses any count above tools/simple.json.

--write lowers the allowances to the present counts, --set also raises them, a crate's name lists its places, --lines leaves clippy out.
Needs the workspace left by tools/rustc_check.py in SW_RUSTC_DIR and a toolchain with clippy (SW_CLIPPY_TOOLCHAIN can select one)."""
import collections, json, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = os.environ.get("SW_RUSTC_DIR", os.path.join(ROOT, "target", "rustc"))
ALLOWED = os.path.join(ROOT, "tools", "simple.json")
TOOLCHAINS = os.path.join(os.environ.get("RUSTUP_HOME", os.path.expanduser("~/.rustup")), "toolchains")
UNPROVED = ("tools/node", "crates/coil", "crates/rootd", "crates/uring", "crates/sysraw", "crates/import", "crates/follow", "crates/granary")
PANICS = ("indexing_slicing", "unwrap_used", "expect_used", "panic", "unreachable", "todo", "unimplemented", "string_slice", "disallowed_methods")
SHAPES = ("too_many_lines", "cognitive_complexity", "excessive_nesting", "too_many_arguments", "type_complexity", "fn_params_excessive_bools",
          "struct_excessive_bools", "option_option", "wildcard_enum_match_arm", "match_wildcard_for_single_variants", "match_same_arms",
          "collapsible_if", "collapsible_match", "single_match_else", "redundant_else", "needless_continue", "manual_let_else", "bool_to_int_with_if",
          "let_underscore_must_use", "map_err_ignore", "unused_result_ok", "unnecessary_wraps", "unused_self", "allow_attributes")
UNUSED = ("dead_code", "unused_imports", "unused_variables", "unused_mut", "unreachable_code")
SILENT = {
    "silent_else": r"\belse\s*\{\s*(?:return\b(?!\s+Err\b)|continue\b|break\b)[^}]*\}",
    "silent_unwrap_or": r"\b(?:unwrap_or(?:_default|_else)?|map_or(?:_else)?)\s*\(",
    "silent_none": r"\bNone\s*=>\s*\{?\s*(?:return\b(?!\s+Err\b)|continue\b|break\b|0\b|false\b|true\b|\(\s*\)|Vec::new\b|None\b|Ok\b)",
    "silent_error": r"\bErr\s*\(\s*_\s*\)\s*=>\s*(?!\{?\s*(?:return\s+)?Err\b)",
}
TOKENS = re.compile(r"""//[^\n]*|/\*.*?\*/|b?r(#*)".*?"\1|b?"(?:\\.|[^"\\])*"|b?'(?:\\.[^']*|[^'\\])'|[A-Za-z_]\w*|=>|&&|\|\||\S""", re.S)
OPTION = re.compile(r'"--[a-z][a-z0-9-]*"')
BRANCHES = {"if", "while", "for", "=>", "&&", "||", "?"}
TESTS = re.compile(r"(^|/)(tests?|bench\w*|vectors)(/|\.)|_tests?\.|^tools/fuzz/")


def toolchain():
    held = [name for name in os.listdir(TOOLCHAINS) if os.path.exists(os.path.join(TOOLCHAINS, name, "bin", "cargo-clippy"))] if os.path.isdir(TOOLCHAINS) else []
    numbered = sorted((name for name in held if name[0].isdigit()), key=lambda name: [int(part) for part in name.split("-")[0].split(".")])
    return os.environ.get("SW_CLIPPY_TOOLCHAIN") or next(iter(numbered[::-1]), None)


def linted(chain):
    env = dict(os.environ, RUSTUP_TOOLCHAIN=chain, CLIPPY_CONF_DIR=os.path.join(ROOT, "tools"), CARGO_TARGET_DIR=os.path.join(WORK, "clippy"))
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    lints = [f"clippy::{name}" for name in PANICS + SHAPES] + list(UNUSED)
    command = ["cargo", "clippy", "--release", "--workspace", "--message-format=json", "--", "-A", "clippy::all", "-A", "warnings"]
    run = subprocess.run(command + [word for lint in lints for word in ("--force-warn", lint)], cwd=WORK, env=env, capture_output=True, text=True)
    entries = [entry for entry in map(json.loads, run.stdout.splitlines()) if entry["reason"] == "compiler-message"]
    if run.returncode != 0:
        sys.exit("simple: clippy failed\n" + "".join(entry["message"]["rendered"] for entry in entries if entry["message"]["level"] == "error")[:4000] + run.stderr[-1000:])
    for entry in entries:
        message = entry["message"]
        rule = (message["code"] or {"code": ""})["code"].removeprefix("clippy::")
        for span in message["spans"]:
            place = os.path.relpath(os.path.join(WORK, span["file_name"]), ROOT)
            copied = re.search(r"(?:^|/)clauses/(\w+)/(.*)", place)
            place = f"crates/{copied[1]}/src/{copied[2]}" if copied else place
            home = "/".join(place.split("/")[:2])
            if span["is_primary"] and not TESTS.search(place) and (rule not in PANICS or home in UNPROVED):
                yield home, rule, place, span["line_start"], span["text"][0]["text"].strip() if span["text"] else ""


def read():
    listed = subprocess.run(["git", "-C", ROOT, "ls-files", "--", "*.rs", "*.rt", "*.py"], capture_output=True, text=True, check=True).stdout.splitlines()
    options = set()
    for place in listed:
        if TESTS.search(place) or not os.path.exists(os.path.join(ROOT, place)):
            continue
        text = open(os.path.join(ROOT, place)).read()
        home = "/".join(place.split("/")[:2]) if place.count("/") > 1 else "tools"
        python = place.endswith(".py")
        yield home, "python" if python else "lines", place, 0, sum(1 for line in text.splitlines() if line.strip())
        if python:
            continue
        for option in set(OPTION.findall(text)) - options:
            options.add(option)
            yield home, "options", place, 0, option
        yield home, "branches", place, 0, sum(1 for token in TOKENS.finditer(text) if token[0] in BRANCHES)
        for rule, pattern in SILENT.items():
            for found in re.finditer(pattern, text):
                yield home, rule, place, text.count("\n", 0, found.start()) + 1, found[0].split("\n")[0]


def main(asked):
    chain = None if "--lines" in asked else toolchain()
    sites = sorted(set(read()) | (set(linted(chain)) if chain else set()), key=str)
    counts = collections.defaultdict(collections.Counter)
    for home, rule, _, _, what in sites:
        counts[home][rule] += what if isinstance(what, int) else 1
    homes = [name for name in asked if not name.startswith("--")]
    if homes:
        for site in sites:
            if site[0] in homes or site[0].split("/")[1] in homes:
                print(*site[1:], sep="\t")
        return
    allowed = json.load(open(ALLOWED)) if os.path.exists(ALLOWED) else {}
    over = [(home, rule, count, allowed.get(home, {}).get(rule, 0)) for home, rules in counts.items() for rule, count in rules.items() if count > allowed.get(home, {}).get(rule, 0)]
    total = sum(counts.values(), collections.Counter())
    print("simple: " + ", ".join(f"{count} {rule}" for rule, count in total.most_common()))
    if "--set" in asked or ("--write" in asked and not over):
        if chain is None:
            sys.exit("simple: the allowances need clippy")
        json.dump({home: dict(sorted(counts[home].items())) for home in sorted(counts)}, open(ALLOWED, "w"), indent=0)
        return
    for home, rule, count, most in over:
        print(f"{home}: {count} {rule}, {most} allowed")
    sys.exit(1 if over else 0)


main(sys.argv[1:])
