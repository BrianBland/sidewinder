import argparse
import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))
sys.path.insert(0, os.path.join(root, "tools", "eest"))
import run as eest

work = os.environ.get("SW_POOLBENCH_DIR", "/tmp/sw-poolbench")


def build():
    os.environ["RUSTFLAGS"] = "-Ctarget-cpu=" + os.environ.get("SW_TARGET_CPU", "native")
    return eest.build(work, os.path.join(here, "driver.rs"), ["txpool", "executor", "chainspec", "evm", "types", "u256"], "poolbench", ['panic = "abort"', "overflow-checks = false"])


def micros(nanos):
    return "%.1f" % (int(nanos) / 1000)


def main():
    parser = argparse.ArgumentParser(description="What the transaction pool costs a block builder, by size and shape of what waits, without execution.")
    parser.add_argument("--quick", action="store_true", help="one small size and few repetitions, to see that it runs")
    parser.add_argument("--filter", default="", help="only cells whose label size/mix/chain/consumption/path contains this; 'targets' for the last line only")
    parser.add_argument("--core", type=int, default=None)
    parser.add_argument("--build-only", action="store_true")
    args = parser.parse_args()
    driver = build()
    if args.build_only:
        return
    pin = ["taskset", "-c", str(args.core)] if args.core is not None else []
    words = (["--quick"] if args.quick else []) + (["--filter", args.filter] if args.filter else [])
    done = subprocess.run(pin + [driver] + words, stdout=subprocess.PIPE, check=True)
    print("| waiting | mix | senders | path | taken | open us | first pick us | all picks us | slowest part us | import us | picks | included | passed | ns per pick |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for line in done.stdout.decode().splitlines():
        words = line.split("\t")
        if words[0] == "CELL":
            fields = dict(zip(words[6::2], words[7::2]))
            row = words[1:4] + [words[4], words[5]] + [micros(fields[name]) for name in ("open_ns", "first_ns", "scan_ns", "slowest_slice_ns", "import_ns")]
            print("| " + " | ".join(row + [fields["yields"], fields["commits"], fields["parks"], fields["ns_per_candidate"]]) + " |")
        if words[0] == "TARGET":
            fields = dict(zip(words[3::2], words[4::2]))
            print()
            print("%s waiting from %s senders:" % (words[1], words[2]))
            print("  first seal of 300 transactions, plan and picks: %s us" % micros(fields["first_seal_300_ns"]))
            print("  reseal picks for 10 new arrivals: %s us" % micros(fields["reseal_10_ns"]))
            print("  import of a block of 310 with 900 changed accounts: %s us" % micros(fields["import_ns"]))
            print("  admission: %s ns for a new sender, %s ns for a known one, %s ns when the pool is full and one must leave" % (fields["admit_new_ns"], fields["admit_known_ns"], fields["admit_full_ns"]))
            print("  memory: %d bytes a transaction beside its %s bytes" % (int(fields["bytes_per_tx"]) - int(fields["raw_bytes"]), fields["raw_bytes"]))


if __name__ == "__main__":
    main()
