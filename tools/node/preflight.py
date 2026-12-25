import ctypes
import errno
import os
import platform
import re
import resource
import shutil
import subprocess
import sys

MIN_RUST = (1, 85)
MIN_KERNEL = (5, 15)
TRIED_KERNEL = (7, 0)
JIT_FLAGS = ("avx", "bmi2", "popcnt", "movbe")
MANY_WRITES = 1 << 40
WIDE_FLAGS = ("avx512f", "avx512vl", "avx512bw", "avx512ifma", "avx512vbmi", "avx512_vbmi2")


def read(path):
    with open(path) as handle:
        return handle.read()


def toolchain_env():
    env = dict(os.environ)
    env["PATH"] = os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
    env.setdefault("RUSTUP_TOOLCHAIN", "stable")
    return env


def version_of(text):
    found = re.search(r"(\d+)\.(\d+)", text)
    return (int(found.group(1)), int(found.group(2))) if found else (0, 0)


def cpu_flags():
    try:
        for line in read("/proc/cpuinfo").splitlines():
            if line.startswith("flags"):
                return set(line.split(":", 1)[1].split())
    except OSError:
        pass
    return set()


def tool_version(name):
    try:
        done = subprocess.run([name, "--version"], capture_output=True, text=True, env=toolchain_env(), timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def ring_refusal():
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        params = ctypes.create_string_buffer(120)
        fd = libc.syscall(425, 4, params)
        if fd >= 0:
            os.close(fd)
            return 0
        return ctypes.get_errno()
    except (OSError, AttributeError):
        return errno.ENOSYS


def clock_unsynchronised():
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        state = libc.adjtimex(ctypes.create_string_buffer(256))
    except (OSError, AttributeError):
        return None
    return None if state < 0 else state == 5


def direct_refused(directory):
    path = os.path.join(directory, ".sidewinder-probe-%d" % os.getpid())
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_DIRECT, 0o600)
    except OSError as error:
        return error.strerror
    os.close(fd)
    os.unlink(path)
    return None


def existing(path):
    path = os.path.abspath(path)
    while not os.path.isdir(path):
        path = os.path.dirname(path)
    return path


def untrimmed(counters, largest_trim, rotational):
    numbers = [int(word) for word in counters.split()]
    if rotational or largest_trim == 0 or len(numbers) < 12:
        return 0
    written = numbers[6] * 512
    return written if written >= MANY_WRITES and numbers[11] == 0 else 0


def drives_below(node):
    below = os.path.join(node, "slaves")
    names = sorted(os.listdir(below)) if os.path.isdir(below) else []
    return [drive for name in names for drive in drives_below(os.path.realpath(os.path.join(below, name)))] or [node]


def untrimmed_drive(place, system="/sys"):
    try:
        device = os.stat(place).st_dev
        found = []
        for node in drives_below(os.path.realpath(os.path.join(system, "dev", "block", "%d:%d" % (os.major(device), os.minor(device))))):
            whole = node if os.path.isdir(os.path.join(node, "queue")) else os.path.dirname(node)
            queue = os.path.join(whole, "queue")
            found.append(untrimmed(read(os.path.join(node, "stat")), int(read(os.path.join(queue, "discard_max_bytes"))), int(read(os.path.join(queue, "rotational")))))
        return sum(found) if all(found) else 0
    except (OSError, ValueError):
        return 0


def mount_of(place):
    place = os.path.realpath(place)
    while not os.path.ismount(place):
        place = os.path.dirname(place)
    return place


OK, WARN, FAIL = "ok", "warn", "FAIL"
TOPS_TODAY_GB = 20
STATE_GB = {"ethereum": 600, "sepolia": 300, "hoodi": 100}
FETCHED_GB = {"ethereum": 350, "sepolia": 170, "hoodi": 40}


def preflight(datadir, network, machine, binary=None):
    lines = []

    def say(level, name, text):
        lines.append((level, name, text))

    arch = platform.machine()
    if sys.platform != "linux" or arch not in ("x86_64", "AMD64"):
        say(FAIL, "platform", "%s on %s: sidewinder runs on x86-64 Linux only. Its store uses io_uring and its JIT emits x86-64 code; use an x86-64 Linux machine or virtual machine." % (arch or "unknown", sys.platform))
        return lines
    say(OK, "platform", "x86-64 Linux")
    flags = cpu_flags()
    missing = [flag for flag in JIT_FLAGS if flag not in flags]
    narrow = [flag for flag in WIDE_FLAGS if flag not in flags]
    if not flags:
        say(WARN, "cpu", "cannot read /proc/cpuinfo; the build uses whatever this CPU has")
    elif missing:
        say(WARN, "cpu", "no %s: the JIT stays off and the node interprets. A CPU from 2015 or later (x86-64-v3) has them." % ", ".join(missing))
    elif narrow:
        say(OK, "cpu", "AVX2 and BMI2, no %s: the portable hashing and pairing code is used, which is slower than the AVX-512 code" % ", ".join(narrow[:3]))
    else:
        say(OK, "cpu", "AVX-512 with IFMA and VBMI: every fast path is used")
    kernel = version_of(os.uname().release)
    if kernel < MIN_KERNEL:
        say(FAIL, "kernel", "Linux %d.%d: the store needs io_uring as in Linux %d.%d or newer. Upgrade the kernel." % (kernel + MIN_KERNEL))
    elif kernel < TRIED_KERNEL:
        say(WARN, "kernel", "Linux %d.%d should do, but nothing older than %d.%d has been tried" % (kernel + TRIED_KERNEL))
    else:
        say(OK, "kernel", "Linux %d.%d" % kernel)
    refusal = ring_refusal()
    if refusal == 0:
        say(OK, "io_uring", "allowed")
    elif refusal == errno.ENOSYS:
        say(FAIL, "io_uring", "this kernel has no io_uring. The store cannot work without it.")
    else:
        say(FAIL, "io_uring", "refused (%s). On the host: sysctl kernel.io_uring_disabled=0. In Docker: run with --security-opt seccomp=unconfined, the default profile blocks io_uring." % os.strerror(refusal))
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    reach = hard if hard != resource.RLIM_INFINITY else 1 << 20
    if max(soft, reach) < 1024:
        say(FAIL, "open files", "limit %d: the node keeps a few hundred sockets and files open. Raise it: ulimit -n 4096." % reach)
    elif max(soft, reach) < 4096:
        say(WARN, "open files", "limit %d is tight with many peers. Raise it if you can: ulimit -n 4096." % reach)
    else:
        say(OK, "open files", "limit %d%s" % (min(reach, max(soft, 65536)), "" if soft >= 4096 else " (raised from %d for the node)" % soft))
    memory, bounded, sizes = machine["memory"], machine["bounded"], machine["sizes"]
    locked = resource.getrlimit(resource.RLIMIT_MEMLOCK)[0]
    if kernel < (5, 12) and locked != resource.RLIM_INFINITY and locked < sizes["pool_gb"] << 30:
        say(WARN, "memlock", "limit %d MB: on kernels before 5.12 the page pool cannot be registered with io_uring and reads take the slower path. Raise it: ulimit -l unlimited." % (locked >> 20))
    else:
        say(OK, "memlock", "not a limit on this kernel")
    gigabytes = memory / 2 ** 30
    source = " (limit of this container or cgroup)" if bounded else ""
    if gigabytes < 3.5:
        say(FAIL, "memory", "%.1f GB%s: too little. 8 GB starts a sync, Base mainnet's state today needs 64 GB." % (gigabytes, source))
    elif not sizes["fits"] and network in FETCHED_GB:
        say(FAIL, "memory", "%.1f GB%s: too little for %s. With its smallest caches the node needs %.1f GB, %.1f of them for the tops of the state trie." % (gigabytes, source, network, sizes["need_mb"] / 1024, sizes["trie_mb"] / 1024))
    elif not sizes["fits"]:
        say(WARN, "memory", "%.1f GB%s: the smallest sizes come to %d MB, so the node may refuse to start or swap. 8 GB or more is better." % (gigabytes, source, sizes["need_mb"]))
    elif sizes["arena_gb"] < 2 * TOPS_TODAY_GB and network == "base-mainnet":
        say(WARN, "memory", "%.1f GB%s: enough to begin (caches %d MB), with %d GB for the tops of the state trie. All of them take %d GB at block 72 million and need twice that to grow freely; with less the largest tries keep coarser tops and their state roots take longer. That it suffices for all of Base mainnet is computed, not tried. 64 GB holds everything." % (gigabytes, source, sizes["cache_mb"], sizes["arena_gb"], TOPS_TODAY_GB))
    else:
        say(OK, "memory", "%.1f GB%s, caches %d MB, %d execution workers on %d cores" % (gigabytes, source, sizes["cache_mb"], sizes["parallel"], machine["cores"]))
    if datadir:
        place = existing(datadir)
        free = shutil.disk_usage(place).free / 2 ** 30
        refusal = direct_refused(place) if os.access(place, os.W_OK) else "not writable"
        if refusal:
            say(FAIL, "disk", "%s: cannot open a file for direct I/O (%s). Put --datadir on ext4 or xfs on a local disk, not tmpfs or a network share." % (place, refusal))
        elif free < 20:
            say(FAIL, "disk", "%.0f GB free in %s: too little to begin. Free space or choose another --datadir." % (free, place))
        elif free < FETCHED_GB.get(network, 0) and not os.path.exists(os.path.join(datadir, "anchor")):
            say(FAIL, "disk", "%.0f GB free in %s: the state of %s alone takes about %d GB, and snap sync fetches all of it at once. Choose another --datadir." % (free, place, network, FETCHED_GB[network]))
        elif free < STATE_GB.get(network, 0) and network != "base-mainnet":
            say(WARN, "disk", "%.0f GB free in %s: plan for %d GB for %s, its history and the blobs." % (free, place, STATE_GB[network], network))
        elif free < 2000 and network == "base-mainnet":
            say(WARN, "disk", "%.0f GB free in %s: enough to begin, not for all of Base mainnet. Its state at block 75 million takes 0.75 TB in our store and grows; plan for 1.5 TB of NVMe." % (free, place))
        else:
            say(OK, "disk", "%.0f GB free in %s, direct I/O works" % (free, place))
        written = untrimmed_drive(place)
        if written:
            say(WARN, "trim", "%.0f TB written since boot and not one trim: an SSD that is never told which blocks are free gets slow under steady writes. Run once: sudo fstrim -v %s. Then weekly: sudo systemctl enable --now fstrim.timer." % (written / 1e12, mount_of(place)))
    binary = binary or {"source": True, "target_cpu": "native"}
    if "refusal" in binary:
        say(FAIL, "binary", binary["refusal"][0].upper() + binary["refusal"][1:] + ".")
    elif "path" in binary:
        say(OK, "binary", "packed %s build of commit %s: %s. Rust is not needed." % (binary["level"], binary["commit"], binary["why"]))
        say(OK, "glibc", "%s here, the binary needs %s or newer" % (binary["glibc"], binary["needs"]))
    else:
        say(OK, "binary", "built on this machine with cargo for target-cpu=%s" % binary.get("target_cpu", "native"))
        cargo, rustc = tool_version("cargo"), tool_version("rustc")
        if cargo is None or rustc is None:
            say(FAIL, "rust", "cargo and rustc not found. Install Rust %d.%d or newer: https://rustup.rs" % MIN_RUST)
        elif version_of(rustc) < MIN_RUST:
            say(FAIL, "rust", "%s is too old for edition 2024. Run: rustup update stable" % rustc)
        else:
            say(OK, "rust", rustc)
    drift = clock_unsynchronised()
    if drift is None:
        say(WARN, "clock", "cannot ask the kernel whether the clock is synchronised. Make sure NTP runs: the node judges how far the tip is by wall time.")
    elif drift:
        say(WARN, "clock", "the kernel says the clock is not synchronised. Turn NTP on (timedatectl set-ntp true): the node judges how far the tip is by wall time.")
    else:
        say(OK, "clock", "synchronised")
    return lines


def report(lines, out=sys.stdout):
    for level, name, text in lines:
        out.write("%-5s %-11s %s\n" % (level, name, text))
    out.flush()
    return not any(level == FAIL for level, _, _ in lines)


