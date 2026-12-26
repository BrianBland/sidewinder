import glob
import os
import re
import sys

FORKS = ["phase0", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas"]
WRAPPERS = ("List", "Vector", "ProgressiveList", "Optional")


def read(specs, upto):
    forms, aliases = {}, {}
    for fork in FORKS[: FORKS.index(upto) + 1]:
        for path in sorted(glob.glob(os.path.join(specs, "specs", fork, "**", "*.md"), recursive=True)):
            text = open(path).read()
            for row in re.finditer(r"^\| `(\w+)`\s*\| `([^`]+)`", text, re.M):
                aliases[row.group(1)] = row.group(2)
            for found in re.finditer(r"```python\n(?:#[^\n]*\n)*class (\w+)\(([^)]*)\):\n(.*?)```", text, re.S):
                name, base, body = found.groups()
                if base not in ("Container", "ProgressiveContainer"):
                    aliases[name] = base
                    continue
                fields = re.findall(r"^    (\w+): ([^#\n]+)", body, re.M)
                forms[name] = [(field, kind.strip()) for field, kind in fields]
    return forms, aliases


def hint(kind, forms, aliases, depth=0):
    kind = kind.strip()
    if kind in forms:
        return kind
    opened = re.match(r"(\w+)\[(.*)\]$", kind)
    if opened and opened.group(1) in WRAPPERS:
        inner, level, cut = opened.group(2), 0, None
        for at, letter in enumerate(inner):
            level += letter == "["
            level -= letter == "]"
            if letter == "," and level == 0:
                cut = at
                break
        return hint(inner if cut is None else inner[:cut], forms, aliases, depth)
    if kind in aliases and depth < 8:
        return hint(aliases[kind], forms, aliases, depth + 1)
    return ""


def table(specs, fork):
    forms, aliases = read(specs, fork)
    lines = []
    for name in sorted(forms):
        fields = ", ".join('("%s", "%s")' % (field, hint(kind, forms, aliases)) for field, kind in forms[name])
        lines.append('    Form { name: "%s", fields: &[%s] },' % (name, fields))
    return lines


def main():
    specs = os.environ.get("SW_CONSENSUS_SPECS")
    if not specs:
        sys.exit("names.py: set SW_CONSENSUS_SPECS to a checkout of ethereum/consensus-specs")
    out = ["pub struct Form {", "    pub name: &'static str,", "    pub fields: &'static [(&'static str, &'static str)],", "}", ""]
    for fork in ("fulu", "gloas"):
        out.append("pub const %s: &[Form] = &[" % fork.upper())
        out += table(specs, fork)
        out += ["];", ""]
    sys.stdout.write("\n".join(out))


main()
