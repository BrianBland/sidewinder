"""Gives rustc the sources of a crate that states contracts.

A `.rt` file is Rattle's: it may hold clauses (`requires`, `ensures`, `total_if`, `panics_only_if`), `ghost` items,
fields and parameters, `impl Model for ..`, `prove! { .. };` and marks such as `#[total]`. rustc reads none of them. `root(crate, work)` names the file cargo compiles: the crate's own `src/lib.rs`
if it has no `.rt` file, or a copy of its tree under `work` where each `.rt` file has become a `.rs` file with
exactly those parts blanked out. Lines and columns stay as they were, and the code that runs is the code that is proved.

    python3 -I tools/clauses.py strip FILE.rt     prints what rustc is given
    python3 -I tools/clauses.py cover             lists what has contracts, crate by crate
    python3 -I tools/clauses.py never_panics      fails unless tools/never_panics.txt names exactly the crates with that mark
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CRATES = os.path.join(ROOT, "crates")
NEVER_PANICS = os.path.join(ROOT, "tools", "never_panics.txt")
MARKS = ("total", "never_panics", "partial", "unconfined", "targets", "dialect")
CLAUSES = ("requires", "ensures", "total_if", "panics_only_if")
TOKEN = re.compile(
    r"""(?P<space>\s+)
      | (?P<comment>//[^\n]*|/\*(?:[^*]|\*(?!/))*\*/)
      | (?P<text>b?r(?P<hash>\#*)".*?"(?P=hash)|b?c?"(?:\\.|[^"\\])*")
      | (?P<char>b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[^}]*\}|.)|[^'\\])')
      | (?P<life>'[A-Za-z_]\w*)
      | (?P<word>[A-Za-z_]\w*)
      | (?P<number>\d[\w]*)
      | (?P<mark>.)""",
    re.X | re.S,
)


class Refused(Exception):
    pass


def tokens(source):
    out, at = [], 0
    while at < len(source):
        found = TOKEN.match(source, at)
        if found.lastgroup not in ("space", "comment"):
            kind = "text" if found.group("text") else found.lastgroup
            out.append((kind, found.group(), at, found.end()))
        at = found.end()
    return out


def clause_end(source, at):
    """The end of the braces that open at `at`. What they hold is AnTT, so only its braces and comments count."""
    depth, here = 0, at
    while here < len(source):
        if source.startswith("--", here) and (here == at or source[here - 1].isspace()):
            here = source.find("\n", here)
            if here < 0:
                break
            continue
        letter = source[here]
        depth += (letter == "{") - (letter == "}")
        here += 1
        if depth == 0:
            return here
    raise Refused(f"line {source.count(chr(10), 0, at) + 1}: braces that never close")


def is_spec(source, found, index):
    if found[index][1] != "spec" or index + 1 >= len(found) or found[index + 1][1] != "{":
        return False
    return source[found[index + 1][3]:].lstrip().startswith("λ")


def strip(source):
    found = tokens(source)
    keep = list(source)

    def line(at):
        return source.count("\n", 0, at) + 1

    def is_at(index, text):
        return index < len(found) and found[index][1] == text

    def at_or_after(place):
        return next((index for index in range(len(found)) if found[index][2] >= place), len(found))

    def braces(index, what):
        if not is_at(index, "{"):
            raise Refused(f"line {line(found[min(index, len(found) - 1)][2])}: {what} that this tool does not know")
        return clause_end(source, found[index][2])

    def ghost(index):
        if is_at(index + 1, "{"):
            end = braces(index + 1, "a ghost block")
            after = at_or_after(end)
        else:
            after = index + 2
            for sign in (":", "="):
                if is_at(after, sign):
                    end = braces(after + 1, "a ghost item")
                    after = at_or_after(end)
            if after == index + 2:
                raise Refused(f"line {line(found[index][2])}: a ghost item that this tool does not know")
        return found[after][3] if is_at(after, ";") or is_at(after, ",") else end

    def bracketed(index, left, right):
        depth = 0
        while index < len(found):
            depth += is_at(index, left) - is_at(index, right)
            index += 1
            if depth == 0:
                return index
        raise Refused(f"a `{left}` that never closes")

    index, done = 0, 0
    while index < len(found):
        kind, text, start, _ = found[index]
        end = None
        if start < done or kind not in ("word", "mark"):
            pass
        elif text == "#":
            name = index + (3 if is_at(index + 1, "!") else 2)
            if is_at(name - 1, "[") and name < len(found) and found[name][1] in MARKS:
                end = found[bracketed(name - 1, "[", "]") - 1][3]
        elif text in CLAUSES or is_spec(source, found, index):
            named = index + 1 < len(found) and found[index + 1][0] == "word"
            end = braces(index + 1 + named, f"a `{text}`")
        elif text == "ghost":
            end = ghost(index)
        elif text == "prove" and is_at(index + 1, "!"):
            end = braces(index + 2, "a `prove!`")
            after = at_or_after(end)
            end = found[after][3] if is_at(after, ";") else end
        elif text == "impl":
            name = bracketed(index + 1, "<", ">") if is_at(index + 1, "<") else index + 1
            if is_at(name, "Model") and is_at(name + 1, "for"):
                body = next(at for at in range(name, len(found)) if is_at(at, "{"))
                end = braces(body, "a model")
        elif text == "use" and "".join(token[1] for token in found[index + 1:index + 9]) == "std::marker::Model;":
            end = found[index + 8][3]
        if end is not None:
            for at in range(start, end):
                if keep[at] != "\n":
                    keep[at] = " "
            done = end
        index += 1
    return "".join(keep)


def contracted(folder):
    return any(name.endswith(".rt") for _, _, names in os.walk(folder) for name in names)


def read(path):
    with open(path, encoding="utf-8") as source:
        return source.read()


def write(path, text):
    if os.path.islink(path) or os.path.isdir(path):
        os.unlink(path)
    if not os.path.exists(path) or read(path) != text:
        with open(path, "w", encoding="utf-8") as out:
            out.write(text)


def root(crate, work, crates=CRATES):
    source = os.path.join(crates, crate, "src")
    if not contracted(source):
        return os.path.join(source, "lib.rs")
    copy = os.path.join(work, "clauses", crate)
    wanted = set()
    for folder, _, names in os.walk(source):
        into = os.path.normpath(os.path.join(copy, os.path.relpath(folder, source)))
        os.makedirs(into, exist_ok=True)
        for name in names:
            given = os.path.join(folder, name)
            if name.endswith(".rt"):
                target = os.path.join(into, name[:-3] + ".rs")
                if os.path.exists(os.path.join(folder, name[:-3] + ".rs")):
                    raise Refused(f"{given}: there is a .rs file of that name")
                try:
                    write(target, strip(read(given)))
                except Refused as reason:
                    raise Refused(f"{given}: {reason}") from None
            else:
                target = os.path.join(into, name)
                if not os.path.islink(target) or os.readlink(target) != given:
                    if os.path.lexists(target):
                        os.unlink(target)
                    os.symlink(given, target)
            wanted.add(target)
    for folder, _, names in os.walk(copy):
        for name in names:
            if os.path.join(folder, name) not in wanted:
                os.unlink(os.path.join(folder, name))
    return os.path.join(copy, "lib.rs")


def functions(source):
    """(name, is public, has an `ensures`, marks) of each function with a body, tests left out."""
    found = tokens(source)
    out, marks, index, public = [], set(), 0, False
    while index < len(found):
        kind, text, _, _ = found[index]
        if text == "#":
            close, depth, words = index + 1, 0, []
            close += is_at_mark(found, close, "!")
            while True:
                depth += (found[close][1] == "[") - (found[close][1] == "]")
                words.append(found[close][1])
                close += 1
                if depth == 0:
                    break
            marks |= set(words)
            index = close
            continue
        if text == "pub":
            public = True
        elif text == "fn" and index + 1 < len(found) and found[index + 1][0] == "word":
            name, depth, at, ensures = found[index + 1][1], 0, index + 2, False
            while at < len(found):
                word = found[at][1]
                if depth == 0 and (word in CLAUSES or is_spec(source, found, at)):
                    ensures |= word == "ensures"
                    while found[at][1] != "{":
                        at += 1
                    end = clause_end(source, found[at][2])
                    while at < len(found) and found[at][2] < end:
                        at += 1
                    continue
                depth += (word in "([") - (word in ")]")
                if depth == 0 and word in "{;":
                    break
                at += 1
            if at < len(found) and found[at][1] == "{" and "test" not in marks:
                out.append((name, public, ensures, marks & set(MARKS)))
            index, marks, public = at, set(), False
        elif text in ("struct", "enum", "impl", "mod", "use", "const", "static", "trait", "type", "let"):
            marks, public = set(), False
        index += 1
    return out


def is_at_mark(found, index, text):
    return 1 if index < len(found) and found[index][1] == text else 0


def cover():
    rows = []
    for crate in sorted(os.listdir(CRATES)):
        all_functions = stated = public = public_stated = 0
        for folder, _, names in os.walk(os.path.join(CRATES, crate, "src")):
            for name in sorted(names):
                if not name.endswith((".rs", ".rt")) or "test" in name or name.startswith(("vectors", "contest")):
                    continue
                for _, is_public, ensures, _ in functions(read(os.path.join(folder, name))):
                    all_functions += 1
                    stated += ensures
                    public += is_public
                    public_stated += is_public and ensures
        rows.append((crate, public_stated, public, stated, all_functions))
    print(f"{'crate':<18}{'public with a contract':>24}{'all with a contract':>22}")
    for crate, a, b, c, d in rows:
        if c:
            print(f"{crate:<18}{f'{a} of {b}':>24}{f'{c} of {d}':>22}")
    a, b, c, d = (sum(row[at] for row in rows) for at in range(1, 5))
    print(f"{'whole repository':<18}{f'{a} of {b}':>24}{f'{c} of {d}':>22}")


def wide_panics(source):
    """Lines of `panics_only_if` clauses whose body is `⊤` or `True`."""
    found = tokens(source)
    bad = []
    for index, (kind, text, start, _) in enumerate(found):
        if kind != "word" or text != "panics_only_if":
            continue
        named = index + 1 < len(found) and found[index + 1][0] == "word"
        open_at = index + 1 + named
        if open_at >= len(found) or found[open_at][1] != "{":
            continue
        end = clause_end(source, found[open_at][2])
        body = source[found[open_at][2] + 1:end - 1]
        inner = []
        for line in body.splitlines():
            cut = line.find("--")
            if cut >= 0 and (cut == 0 or line[cut - 1].isspace()):
                line = line[:cut]
            inner.append(line)
        body = " ".join(inner).strip()
        while body.startswith("(") and body.endswith(")"):
            body = body[1:-1].strip()
        if body in ("⊤", "True"):
            bad.append(source.count("\n", 0, start) + 1)
    return bad


def never_panics():
    marked = []
    for crate in sorted(os.listdir(CRATES)):
        lib = os.path.join(CRATES, crate, "src", "lib.rt")
        if os.path.exists(lib) and re.search(r"^#!\[(never_panics|total)\]$", read(lib), re.M):
            marked.append(crate)
    listed = read(NEVER_PANICS).split()
    if marked != listed:
        lost, new = sorted(set(listed) - set(marked)), sorted(set(marked) - set(listed))
        sys.exit(f"{NEVER_PANICS}: without the mark in src/lib.rt: {lost}; marked but not listed: {new}")
    wide = []
    for crate in marked:
        for folder, _, names in os.walk(os.path.join(CRATES, crate, "src")):
            for name in sorted(names):
                if not name.endswith(".rt"):
                    continue
                path = os.path.join(folder, name)
                for line in wide_panics(read(path)):
                    wide.append(f"{os.path.relpath(path, ROOT)}:{line}")
    if wide:
        sys.exit("marked crate with panics_only_if { ⊤ }: " + ", ".join(wide))
    print(f"{len(marked)} crates never panic")


if __name__ == "__main__":
    if sys.argv[1:] == ["cover"]:
        cover()
    elif sys.argv[1:] == ["never_panics"]:
        never_panics()
    elif len(sys.argv) == 3 and sys.argv[1] == "strip":
        try:
            sys.stdout.write(strip(read(sys.argv[2])))
        except Refused as reason:
            sys.exit(f"{sys.argv[2]}: {reason}")
    else:
        sys.exit(__doc__)
