import os
import re
import subprocess
import sys

BASE = os.path.expanduser(os.environ.get("BASE_REPO") or sys.exit("set BASE_REPO to a checkout of https://github.com/base/base"))
COMMON = os.path.join(BASE, "crates", "common")
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src", "sigs.rs")

ENUMS = {"PausableFeature", "PolicyType", "B20Variant"}

SOURCES = [
    ("activation", "precompile-abi/src/lib.rs", "IActivationRegistry", None),
    ("ib20", "precompiles/src/common/abi/v2.rs", "IB20", None),
    ("ib20_v1", "precompiles/src/common/abi/v1.rs", "IB20", "functions"),
    ("asset", "precompiles/src/b20_asset/abi/v2.rs", "IB20Asset", None),
    ("asset_v1", "precompiles/src/b20_asset/abi/v1.rs", "IB20Asset", "functions"),
    ("stablecoin", "precompiles/src/b20_stablecoin/abi.rs", "IB20Stablecoin", None),
    ("factory", "precompiles/src/b20_factory/abi/v1.rs", "IB20Factory", None),
    ("policy", "precompiles/src/policy/abi/v3.rs", "IPolicyRegistry", None),
    ("policy_v2", "precompiles/src/policy/abi/v2.rs", "IPolicyRegistry", "functions"),
    ("policy_v1", "precompiles/src/policy/abi/v1.rs", "IPolicyRegistry", "functions"),
    ("nonce", "precompiles/src/nonce/abi.rs", "INonceManager", None),
    ("txcontext", "precompiles/src/tx_context/abi.rs", "ITransactionContext", None),
]

SHARED_ERRORS = {"DelegateCallNotAllowed", "NonPayable"}

VERSIONED = {"ib20", "ib20_v1", "asset", "asset_v1", "policy", "policy_v1", "policy_v2"}

NAMESPACES = [
    ("ACTIVATION_ROOT", "base.activation_registry"),
    ("POLICY_ROOT", "base.policy_registry"),
    ("NONCE_ROOT", "base.nonce_manager"),
    ("B20_ROOT", "base.b20"),
    ("STABLECOIN_ROOT", "base.b20.stablecoin"),
    ("ASSET_ROOT", "base.b20.asset"),
]

B256_SOURCES = [
    "precompile-abi/src/lib.rs",
    "precompiles/src/common/policy_type.rs",
    "precompiles/src/common/ops/roles.rs",
    "precompiles/src/common/ops/permit.rs",
    "precompiles/src/b20_asset/logic/v3.rs",
]

CACHE = {}


def keccak_text(text):
    if text not in CACHE:
        out = subprocess.run(["cast", "keccak", text], capture_output=True, text=True, check=True).stdout.strip()
        CACHE[text] = out[2:]
    return CACHE[text]


def keccak_hex(hexdata):
    out = subprocess.run(["cast", "keccak", "0x" + hexdata], capture_output=True, text=True, check=True).stdout.strip()
    return out[2:]


def interface_body(path, name):
    text = open(os.path.join(COMMON, path)).read()
    text = re.sub(r"//[^\n]*", "", text)
    start = text.index("interface " + name)
    brace = text.index("{", start)
    depth = 0
    at = brace
    while True:
        if text[at] == "{":
            depth += 1
        elif text[at] == "}":
            depth -= 1
            if depth == 0:
                break
        at += 1
    return text[brace + 1:at]


def canonical_type(raw):
    parts = raw.split()
    base = parts[0]
    suffix = ""
    match = re.match(r"^([A-Za-z0-9_]+)((\[\d*\])*)$", base)
    name, suffix = match.group(1), match.group(2)
    if name in ENUMS:
        name = "uint8"
    return name + suffix


def canonical_params(params):
    params = params.strip()
    if not params:
        return ""
    return ",".join(canonical_type(p.strip()) for p in params.split(","))


def snake(name):
    if name.upper() == name:
        return name
    out = ""
    for index, ch in enumerate(name):
        if ch.isupper() and index > 0 and (not name[index - 1].isupper() or (index + 1 < len(name) and name[index + 1].islower())):
            out += "_"
        out += ch.upper()
    return out


def parse(path, name):
    body = interface_body(path, name)
    body = re.sub(r"struct\s+\w+\s*\{[^}]*\}", "", body)
    body = re.sub(r"enum\s+\w+\s*\{[^}]*\}", "", body)
    items = []
    for statement in body.split(";"):
        statement = " ".join(statement.split())
        match = re.match(r"^(function|error|event)\s+(\w+)\s*\((.*?)\)", statement)
        if not match:
            continue
        kind, ident, params = match.group(1), match.group(2), match.group(3)
        items.append((kind, ident, ident + "(" + canonical_params(params) + ")"))
    return items


def bytes_literal(hexdata):
    return "[" + ", ".join("0x" + hexdata[i:i + 2] for i in range(0, len(hexdata), 2)) + "]"


def b256_constants():
    found = []
    for path in B256_SOURCES:
        text = open(os.path.join(COMMON, path)).read()
        for match in re.finditer(r"const\s+(\w+):\s*B256\s*=\s*(?:alloy_primitives::)?b256!\(\s*\"(?:0x)?([0-9a-fA-F]{64})\"\s*\)", text):
            found.append((match.group(1), match.group(2).lower(), path))
        if path.endswith("lib.rs"):
            for match in re.finditer(r"Self::(\w+)\s*=>\s*\{\s*b256!\(\"0x([0-9a-f]{64})\"\)", text):
                found.append(("FEATURE_" + snake(match.group(1)), match.group(2), path))
    return found


def main():
    lines = []
    for module, path, name, only in SOURCES:
        items = parse(path, name)
        lines.append("pub mod " + module + " {")
        selectors = []
        for kind, ident, signature in items:
            digest = keccak_text(signature)
            if kind == "function":
                selectors.append((snake(ident), digest[:8]))
                if only is None:
                    lines.append("    pub const F_%s: u32 = 0x%s;" % (snake(ident), digest[:8]))
            elif only is None and kind == "error" and ident not in SHARED_ERRORS:
                lines.append("    pub const E_%s: u32 = 0x%s;" % (snake(ident), digest[:8]))
            elif only is None and kind == "event":
                lines.append("    pub const T_%s: [u8; 32] = %s;" % (snake(ident), bytes_literal(digest)))
        if module in VERSIONED:
            lines.append("    pub const FUNCTIONS: [u32; %d] = [%s];" % (len(selectors), ", ".join("0x" + s for _, s in selectors)))
        if os.environ.get("NATIVE_GEN_NAMES") == "1" or only is None:
            lines.append("    #[cfg(test)]")
            lines.append("    pub const SIGNATURES: [(&str, &str, u32); %d] = [" % len(items))
            for kind, ident, signature in items:
                lines.append("        (\"%s\", \"%s\", 0x%s)," % (kind, signature, keccak_text(signature)[:8]))
            lines.append("    ];")
        lines.append("}")
        lines.append("")
    lines.append("pub const E_PANIC: u32 = 0x%s;" % keccak_text("Panic(uint256)")[:8])
    lines.append("pub const E_DELEGATE_CALL_NOT_ALLOWED: u32 = 0x%s;" % keccak_text("DelegateCallNotAllowed()")[:8])
    lines.append("pub const E_NON_PAYABLE: u32 = 0x%s;" % keccak_text("NonPayable()")[:8])
    lines.append("")
    for const, namespace in NAMESPACES:
        inner = int(keccak_text(namespace), 16) - 1
        root = int(keccak_hex("%064x" % inner), 16) & ~0xff
        limbs = [(root >> (64 * i)) & 0xffffffffffffffff for i in range(4)]
        lines.append("pub const %s: [u64; 4] = [%s];" % (const, ", ".join("0x%016x" % limb for limb in limbs)))
        lines.append("#[cfg(test)]")
        lines.append("pub const %s_NAMESPACE: &str = \"%s\";" % (const, namespace))
    lines.append("")
    seen = set()
    for const, value, path in b256_constants():
        if const in seen:
            continue
        seen.add(const)
        lines.append("pub const %s: [u8; 32] = %s;" % (const, bytes_literal(value)))
    lines.append("pub const MARKER_CODE_HASH: [u8; 32] = %s;" % bytes_literal(keccak_hex("ef")))
    lines.append("pub const EIP712_VERSION_HASH_INPUT: [u8; 1] = [0x31];")
    open(OUT, "w").write("\n".join(lines) + "\n")
    sys.stdout.write("wrote %s (%d lines)\n" % (OUT, len(lines)))


main()
