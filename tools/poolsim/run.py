import argparse
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import clauses

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORK = os.environ.get("SW_POOLSIM_DIR", "/tmp/sw-poolsim")
LARGE = os.environ.get("SW_LARGE_DIR", os.path.join(ROOT, "fixtures", "large"))
PRESTATE = os.environ.get("SW_PRESTATE_DIR", os.path.join(LARGE, "prestate"))
CRATES = os.path.join(ROOT, "crates")
CACHE = os.path.join(WORK, "cache")
STAGES = ("pre", "plan", "exec", "seal")


def deps_of(name):
    text = open(os.path.join(CRATES, name, "BUILD.bazel")).read()
    return sorted(set(re.findall(r'"//crates/([a-z0-9_]+)"', text)))


def closure(names):
    seen = []
    queue = list(names)
    while queue:
        name = queue.pop()
        if name in seen:
            continue
        seen.append(name)
        queue.extend(deps_of(name))
    return sorted(seen)


def build_driver(unchecked):
    members = closure(["poolsim"])
    os.makedirs(WORK, exist_ok=True)
    for name in members:
        directory = os.path.join(WORK, name)
        os.makedirs(directory, exist_ok=True)
        lines = ["[package]", 'name = "%s"' % name, 'version = "0.0.0"', 'edition = "2024"', "", "[lib]",
                 'path = "%s"' % clauses.root(name, WORK, CRATES), "", "[dependencies]"]
        lines += ['%s = { path = "../%s" }' % (dep, dep) for dep in deps_of(name)]
        lines += ["", "[lints.rust]", 'unexpected_cfgs = "allow"']
        open(os.path.join(directory, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    directory = os.path.join(WORK, "poolsim_driver")
    os.makedirs(directory, exist_ok=True)
    lines = ["[package]", 'name = "poolsim_driver"', 'version = "0.0.0"', 'edition = "2024"', "", "[[bin]]",
             'name = "poolsim_driver"', 'path = "%s"' % os.path.join(ROOT, "tools", "poolsim", "driver.rs"), "",
             "[dependencies]"]
    lines += ['%s = { path = "../%s" }' % (dep, dep)
              for dep in ["poolsim", "builder", "executor", "evm", "chainspec", "keyed", "u256", "types", "sched"]]
    open(os.path.join(directory, "Cargo.toml"), "w").write("\n".join(lines) + "\n")
    workspace = ["[workspace]", 'resolver = "2"',
                 "members = [" + ", ".join('"%s"' % member for member in members + ["poolsim_driver"]) + "]", "",
                 "[profile.release]", "overflow-checks = %s" % ("false" if unchecked else "true"), ""]
    open(os.path.join(WORK, "Cargo.toml"), "w").write("\n".join(workspace))
    env = dict(os.environ)
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    env["RUSTFLAGS"] = "-C target-cpu=native"
    target = os.path.join(WORK, "target-unchecked" if unchecked else "target")
    env["CARGO_TARGET_DIR"] = target
    subprocess.run(["cargo", "build", "-q", "--release", "-p", "poolsim_driver"], cwd=WORK, env=env, check=True)
    return os.path.join(target, "release", "poolsim_driver")


def strip(text):
    return text[2:] if text.startswith("0x") else text


def number_or_dash(value):
    return "-" if value is None else str(int(value, 16))


def record_lines(record, prestate):
    block = record["block"]
    beacon = block.get("parentBeaconBlockRoot")
    withdrawals = block.get("withdrawalsRoot")
    lines = ["block %d %s %s %d %d %d %d %d %s %s %s %s %s %s %s %s %s" % (
        int(block["number"], 16), strip(block["hash"]), strip(block["parentHash"]), int(block["timestamp"], 16),
        int(block["timestampMs"], 16) if block.get("timestampMs") else int(block["timestamp"], 16) * 1000,
        int(block["gasLimit"], 16), int(block["gasUsed"], 16), int(block["baseFeePerGas"], 16),
        number_or_dash(block.get("blobGasUsed")), strip(block["extraData"]), strip(block["miner"]),
        strip(block["mixHash"]), strip(beacon) if beacon else "-", strip(block["stateRoot"]),
        strip(withdrawals) if withdrawals else "00" * 32, strip(block["receiptsRoot"]),
        strip(block["transactionsRoot"]))]
    for raw, receipt in zip(record["raw_transactions"], record["receipts"]):
        lines.append("tx %s %d %d %d %s" % (
            strip(raw), int(receipt["gasUsed"], 16), int(receipt.get("effectiveGasPrice") or "0x0", 16),
            int(receipt.get("l1Fee") or "0x0", 16), strip(receipt["from"])))
    for address, account in prestate["accounts"].items():
        if account is None:
            lines.append("absent " + address)
        else:
            lines.append("account %s %s %d %s" % (address, account["balance"], account["nonce"],
                                                  account["code"] if account["code"] else "-"))
    for address, slots in prestate["storage"].items():
        for slot, value in slots.items():
            lines.append("storage %s %s %s" % (address, slot, value))
    for number, block_hash in prestate["blockhashes"].items():
        lines.append("blockhash %s %s" % (number, block_hash))
    return "\n".join(lines) + "\n"


def block_files():
    names = sorted(name for name in os.listdir(LARGE) if name.endswith(".jsonl"))
    return [os.path.join(LARGE, name) for name in names]


def fill_cache(first, last):
    os.makedirs(CACHE, exist_ok=True)
    wanted = set(number for number in range(first, last + 1)
                 if not os.path.exists(os.path.join(CACHE, "%d.txt" % number)))
    if not wanted:
        return
    for path in block_files():
        with open(path, "rb") as handle:
            for line in handle:
                match = re.match(rb'\{"number":\s*(\d+)', line)
                if not match or int(match.group(1)) not in wanted:
                    continue
                number = int(match.group(1))
                source = os.path.join(PRESTATE, "%d.json" % number)
                if not os.path.exists(source):
                    continue
                text = record_lines(json.loads(line), json.load(open(source)))
                temporary = os.path.join(CACHE, "%d.txt.%d" % (number, os.getpid()))
                open(temporary, "w").write(text)
                os.replace(temporary, os.path.join(CACHE, "%d.txt" % number))
                wanted.discard(number)


def parse_line(line):
    fields = line.split()
    row = {"number": int(fields[1])}
    for field in fields[2:]:
        key, _, value = field.partition("=")
        row[key] = int(value) if re.fullmatch(r"\d+", value) else value
    return row


def quantile(values, fraction):
    if not values:
        return 0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(fraction * len(ordered)))]


def total(rows, key):
    return sum(row.get(key, 0) for row in rows)


def ratio(numerator, denominator):
    return "%.4f" % (numerator / denominator) if denominator else "-"


def stage_table(rows, prefix):
    lines = []
    sums = [row[prefix + "ns_pre"] + row[prefix + "ns_plan"] + row[prefix + "ns_exec"] + row[prefix + "ns_seal"]
            for row in rows]
    for stage in STAGES:
        values = [row[prefix + "ns_" + stage] for row in rows]
        lines.append("  %-5s p50 %9.1f us  p99 %9.1f us  share %5.1f%%" % (
            stage, quantile(values, 0.5) / 1e3, quantile(values, 0.99) / 1e3,
            100.0 * sum(values) / max(1, sum(sums))))
    lines.append("  %-5s p50 %9.1f us  p99 %9.1f us" % ("total", quantile(sums, 0.5) / 1e3, quantile(sums, 0.99) / 1e3))
    seal_ns = max(1, total(rows, prefix + "ns_seal"))
    lines.append("  seal split: executor finish (receipts root, state diff) %.1f%%, transactions root %.1f%%, rest %.1f%%" % (
        100.0 * total(rows, prefix + "ns_seal_finish") / seal_ns, 100.0 * total(rows, prefix + "ns_seal_txroot") / seal_ns,
        100.0 * (seal_ns - total(rows, prefix + "ns_seal_finish") - total(rows, prefix + "ns_seal_txroot")) / seal_ns))
    exec_ns = total(rows, prefix + "ns_exec")
    gas = total(rows, prefix + "pool_gas")
    per_block = [row[prefix + "pool_gas"] * 1e3 / row[prefix + "ns_exec"] for row in rows if row[prefix + "ns_exec"]]
    plan_ns = total(rows, prefix + "ns_plan")
    lines.append("  exec throughput %.1f Mgas/s aggregate, p50 %.1f, p1 %.1f; plan scan %.0f candidates/ms" % (
        gas * 1e3 / max(1, exec_ns), quantile(per_block, 0.5), quantile(per_block, 0.01),
        (total(rows, prefix + "considered") + total(rows, prefix + "hidden")) * 1e6 / max(1, plan_ns)))
    return lines


def summarize(rows, label):
    lines = ["== %s ==" % label]
    statuses = {}
    for row in rows:
        statuses[row.get("replay", row.get("status"))] = statuses.get(row.get("replay", row.get("status")), 0) + 1
    lines.append("blocks %d; replay status: %s" % (len(rows), " ".join(
        "%s=%d" % item for item in sorted(statuses.items(), key=lambda item: -item[1]))))
    clean = [row for row in rows if row.get("replay") == "ok"]
    lines.append("native-free blocks with exact replay (header hash, receipts root, gas, fees, re-execution): %d" %
                 len(clean))
    if not clean:
        return lines
    lines.append("replay mode over those blocks (pool = block's own txs, original order):")
    lines += stage_table(clean, "r_")
    sims = {}
    for row in clean:
        sims[row["sim"]] = sims.get(row["sim"], 0) + 1
    lines.append("sim status over those blocks: %s" % " ".join("%s=%d" % item for item in sorted(sims.items())))
    good = [row for row in clean if row["sim"] == "ok"]
    if not good:
        return lines
    count = len(good)
    lines.append("sim mode, per block mean over %d blocks (built vs actual):" % count)
    lines.append("  pool gas      %12.0f vs %12.0f  ratio %s" % (
        total(good, "s_pool_gas") / count, total(good, "actual_pool_gas") / count,
        ratio(total(good, "s_pool_gas"), total(good, "actual_pool_gas"))))
    lines.append("  block gas     %12.0f vs %12.0f  fill %.2f%% vs %.2f%% of gas limit" % (
        total(good, "built_gas") / count, total(good, "actual_gas") / count,
        100.0 * total(good, "built_gas") / total(good, "gas_limit"),
        100.0 * total(good, "actual_gas") / total(good, "gas_limit")))
    lines.append("  pool txs      %12.1f vs %12.1f" % (total(good, "s_included") / count, total(good, "actual_txs") / count))
    lines.append("  of the block's own pool txs, %.2f%% are in the built block" % (
        100.0 * total(good, "own_included") / max(1, total(good, "actual_txs"))))
    for key, name in (("prio", "priority fee"), ("base", "base fee"), ("l1", "L1 data fee")):
        lines.append("  %-13s %12.4e vs %12.4e wei  ratio %s" % (
            name, total(good, "s_" + key) / count, total(good, "actual_" + key) / count,
            ratio(total(good, "s_" + key), total(good, "actual_" + key))))
    lines.append("  candidates in pool %.1f, visible %.1f, executed %.1f, included %.1f, unreached %.1f" % (
        total(good, "candidates") / count, total(good, "s_considered") / count, total(good, "s_executed") / count,
        total(good, "s_included") / count, total(good, "s_unreached") / count))
    reasons = {}
    for row in good:
        for key, value in row.items():
            if key.startswith("s_rej_"):
                reasons[key[6:]] = reasons.get(key[6:], 0) + value
    lines.append("  rejected (total over blocks): %s" % (" ".join(
        "%s=%d" % item for item in sorted(reasons.items(), key=lambda item: -item[1])) or "none"))
    lines.append("  veto rounds: native=%d state_unavailable=%d; build rounds p50 %d p99 %d max %d" % (
        total(good, "veto_native"), total(good, "veto_state"), quantile([row["rounds"] for row in good], 0.5),
        quantile([row["rounds"] for row in good], 0.99), max(row["rounds"] for row in good)))
    lines.append("  re-execution identical: %d of %d" % (count, count))
    if total(good, "s_spec_planned"):
        planned = total(good, "s_spec_planned")
        speculate = [row["s_ns_speculate"] for row in good]
        lines.append("  speculation: planned %.1f/block, executions %.3f/planned, aborts %.3f/planned, tainted %.3f/planned, "
                     "committed %.3f/included, stale at commit %.3f/planned; speculate stage p50 %.1f us p99 %.1f us" % (
                         planned / count, total(good, "s_spec_executions") / planned,
                         total(good, "s_spec_aborts") / planned, total(good, "s_spec_tainted") / planned,
                         total(good, "s_spec_committed") / max(1, total(good, "s_included")),
                         total(good, "s_spec_stale") / planned, quantile(speculate, 0.5) / 1e3,
                         quantile(speculate, 0.99) / 1e3))
    lines.append("sim mode stage wall time:")
    lines += stage_table(good, "s_")
    return lines


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--from", dest="first", type=int, required=True)
    parser.add_argument("--to", dest="last", type=int, required=True)
    parser.add_argument("--lookahead", type=int, default=10)
    parser.add_argument("--jitter-ms", type=int, default=200)
    parser.add_argument("--seal-offset-ms", type=int, default=150)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--all-visible", action="store_true")
    parser.add_argument("--order", choices=("tip", "fifo"), default="tip")
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--gas-limit-cap", type=int)
    parser.add_argument("--unchecked", action="store_true")
    parser.add_argument("--label", default="run")
    parser.add_argument("--parallel", type=int, default=0)
    parser.add_argument("--budget-percent", type=int, default=200)
    arguments = parser.parse_args()
    driver = build_driver(arguments.unchecked)
    fill_cache(arguments.first - 1, arguments.last + arguments.lookahead)
    command = [driver, CACHE, os.path.join(PRESTATE, "code"), str(arguments.first), str(arguments.last),
               str(arguments.lookahead), str(arguments.jitter_ms), str(arguments.seal_offset_ms), str(arguments.seed),
               "all" if arguments.all_visible else "window", arguments.order, str(arguments.repeat),
               str(arguments.gas_limit_cap) if arguments.gas_limit_cap else "-", str(arguments.parallel),
               str(arguments.budget_percent)]
    done = subprocess.run(command, stdout=subprocess.PIPE, check=True)
    text = done.stdout.decode()
    open(os.path.join(WORK, "%s.log" % arguments.label), "w").write(text)
    rows = [parse_line(line) for line in text.splitlines() if line.startswith("block ")]
    label = "%s: blocks %d..%d lookahead=%d jitter=%dms seal_offset=%dms seed=%d visible=%s order=%s checks=%s" % (
        arguments.label, arguments.first, arguments.last, arguments.lookahead, arguments.jitter_ms,
        arguments.seal_offset_ms, arguments.seed, "all" if arguments.all_visible else "arrived", arguments.order,
        "off" if arguments.unchecked else "on")
    print("\n".join(summarize(rows, label)))
    bad = [row["number"] for row in rows if row.get("replay") == "ok" and row.get("sim") != "ok"]
    if bad:
        print("sim failures on replay-exact blocks: %s" % bad[:40])
        sys.exit(1)


if __name__ == "__main__":
    main()
