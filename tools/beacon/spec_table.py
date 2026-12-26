import json
import sys

COMPUTED = ["CONFIG_NAME", "ATTESTER_SLASHINGS_DISABLED_EPOCH", "GENESIS_FORK_VERSION", "DEPOSIT_CHAIN_ID", "DEPOSIT_NETWORK_ID", "BLOB_SCHEDULE", "GAS_LIMIT_SCHEDULE"]
COMPUTED += ["%s_FORK_%s" % (fork, part) for fork in ["ALTAIR", "BELLATRIX", "CAPELLA", "DENEB", "ELECTRA", "FULU", "GLOAS"] for part in ["VERSION", "EPOCH"]]


def main():
    if len(sys.argv) < 4 or len(sys.argv) % 2 == 1:
        sys.exit("usage: spec_table.py OUT.rs NAME SPEC.json [NAME SPEC.json...]: the answers of /eth/v1/config/spec of each network, the first is the base")
    specs = [(sys.argv[at], json.load(open(sys.argv[at + 1]))["data"]) for at in range(2, len(sys.argv), 2)]
    base = specs[0][1]
    for name, spec in specs:
        if list(spec) != list(base) and set(spec) != set(base):
            sys.exit("%s has other keys than %s" % (name, specs[0][0]))
    own = [key for key in base if key not in COMPUTED and any(spec[key] != base[key] for _, spec in specs)]
    lines = ["pub const KEYS: &[(&str, &str)] = &["]
    for key, value in base.items():
        if key in COMPUTED or key in own:
            value = ""
        elif not isinstance(value, str) or value == "":
            sys.exit("%s is not text" % key)
        lines.append('    ("%s", "%s"),' % (key, value))
    lines.append("];")
    for name, spec in specs:
        lines += ["", "pub const %s: &[(&str, &str)] = &[" % name.upper()]
        lines += ['    ("%s", "%s"),' % (key, spec[key]) for key in own]
        lines.append("];")
    lines += ["", "pub fn of(name: &str) -> &'static [(&'static str, &'static str)] {", "    match name {"]
    lines += ['        "%s" => %s,' % (name, name.upper()) for name, _ in specs]
    lines += ["        _ => &[],", "    }", "}", ""]
    open(sys.argv[1], "w").write("\n".join(lines))


main()
