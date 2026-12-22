import argparse
import glob
import json
import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))
sys.path.insert(0, os.path.join(root, "tools", "eest"))
import run as eest

work = os.environ.get("SW_EVMSPEED_DIR", "/tmp/sw-evmspeed")


def build(memo):
    place = os.path.join(work, "memo" if memo else "plain")
    os.environ["RUSTFLAGS"] = ("-Ctarget-cpu=" + os.environ.get("SW_TARGET_CPU", "native") + " " + os.environ.get("SW_EVMSPEED_RUSTFLAGS", "")).strip() + ("" if memo else " --cfg no_keccak_memo")
    return eest.build(place, os.path.join(here, "driver.rs"), ["eest", "evm", "forge", "u256"], "evmspeed", ['panic = "abort"', "overflow-checks = false"])


def ready(path):
    suite = json.load(open(path))
    older = False
    for case in suite.values():
        for fork in ("Istanbul", "Berlin"):
            if fork in case["post"]:
                case["post"] = {"Cancun": case["post"][fork]}
                older = True
        for posts in case["post"].values():
            for post in posts:
                if post.get("expectException", "") is None:
                    del post["expectException"]
    os.makedirs(os.path.join(work, "fixtures"), exist_ok=True)
    out = os.path.join(work, "fixtures", os.path.basename(path))
    json.dump(suite, open(out, "w"))
    return out, older


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("fixtures", nargs="+")
    parser.add_argument("--core", type=int, default=None)
    parser.add_argument("--millis", type=int, default=300)
    parser.add_argument("--build-only", action="store_true")
    args = parser.parse_args()
    files = sorted(path for place in args.fixtures for path in (glob.glob(os.path.join(place, "*.json")) if os.path.isdir(place) else [place]))
    drivers = {name: build(name == "memo") for name in ("plain", "memo")}
    if args.build_only:
        return
    files, older = zip(*[ready(path) for path in files])
    older = {os.path.basename(path)[:-5] for path, flag in zip(files, older) if flag}
    pin = ["taskset", "-c", str(args.core)] if args.core is not None else []
    rows = {}
    for name, driver in drivers.items():
        done = subprocess.run(pin + [driver, str(args.millis)] + list(files), stdout=subprocess.PIPE, check=True)
        for line in done.stdout.decode().splitlines():
            stem, case, checked, status, gas, median, best, samples = line.split("\t")
            rows.setdefault((stem, case), {})[name] = (checked, status, int(gas), float(median), float(best))
    print("%-24s %-40s %-12s %12s %12s %10s %12s" % ("file", "case", "check", "gas", "us", "Mgas/s", "us with memo"))
    for (stem, case), got in rows.items():
        checked, status, gas, median, _ = got["plain"]
        print("%-24s %-40s %-12s %12d %12.3f %10.0f %12.3f" % (stem[:24], case[:40], status if status != "Success" else "newer fork" if stem in older else checked, gas, median / 1000, gas * 1000 / median, got["memo"][3] / 1000))


if __name__ == "__main__":
    main()
