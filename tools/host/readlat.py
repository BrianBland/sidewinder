import argparse, mmap, os, random, statistics, time

def run(path, count, gap_ms, spin):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECT)
    size = os.fstat(fd).st_size or os.lseek(fd, 0, os.SEEK_END)
    pages = size // 4096
    buf = mmap.mmap(-1, 4096)
    rng = random.Random(7)
    out = []
    for _ in range(count):
        if gap_ms:
            end = time.perf_counter() + gap_ms / 1000
            if spin:
                while time.perf_counter() < end:
                    pass
            else:
                time.sleep(gap_ms / 1000)
        off = rng.randrange(pages) * 4096
        t = time.perf_counter_ns()
        os.preadv(fd, [buf], off)
        out.append((time.perf_counter_ns() - t) / 1000)
    os.close(fd)
    out.sort()
    q = lambda p: out[min(len(out) - 1, int(p * len(out)))]
    return q(0.5), q(0.9), q(0.99), statistics.fmean(out)

def main():
    a = argparse.ArgumentParser()
    a.add_argument("path")
    a.add_argument("--count", type=int, default=2000)
    a.add_argument("--gaps", default="0,1,20")
    a.add_argument("--spin", action="store_true")
    o = a.parse_args()
    for g in [float(x) for x in o.gaps.split(",")]:
        p50, p90, p99, mean = run(o.path, o.count, g, o.spin)
        print(f"gap_ms={g:g} spin={int(o.spin)} p50={p50:.0f} p90={p90:.0f} p99={p99:.0f} mean={mean:.0f} us")

main()
