import os
import subprocess
import sys
import tempfile

HEADERS = [
    "stddef.h",
    "stdio.h",
    "errno.h",
    "fcntl.h",
    "time.h",
    "sys/mman.h",
    "poll.h",
    "sys/socket.h",
    "sys/uio.h",
    "sys/eventfd.h",
    "sys/random.h",
    "sys/prctl.h",
    "netinet/in.h",
    "netinet/tcp.h",
    "linux/mman.h",
    "linux/futex.h",
    "asm/unistd_64.h",
]

SYSCALLS = [
    "read",
    "write",
    "close",
    "mmap",
    "mprotect",
    "munmap",
    "pread64",
    "pwrite64",
    "mremap",
    "madvise",
    "nanosleep",
    "getpid",
    "socket",
    "connect",
    "shutdown",
    "bind",
    "listen",
    "getsockname",
    "setsockopt",
    "getsockopt",
    "fsync",
    "ftruncate",
    "prctl",
    "gettid",
    "futex",
    "sched_setaffinity",
    "sched_getaffinity",
    "clock_gettime",
    "openat",
    "unlinkat",
    "accept4",
    "poll",
    "sendto",
    "recvfrom",
    "eventfd2",
    "getcpu",
    "getrandom",
    "memfd_create",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
]

FLAGS = [
    "PROT_NONE",
    "PROT_READ",
    "PROT_WRITE",
    "PROT_EXEC",
    "MAP_SHARED",
    "MAP_PRIVATE",
    "MAP_FIXED",
    "MAP_FIXED_NOREPLACE",
    "MAP_ANONYMOUS",
    "MAP_NORESERVE",
    "MAP_POPULATE",
    "MAP_HUGETLB",
    "MAP_HUGE_SHIFT",
    "MAP_HUGE_2MB",
    "MAP_HUGE_1GB",
    "MREMAP_MAYMOVE",
    "MREMAP_FIXED",
    "MADV_NORMAL",
    "MADV_RANDOM",
    "MADV_SEQUENTIAL",
    "MADV_WILLNEED",
    "MADV_DONTNEED",
    "MADV_FREE",
    "MADV_HUGEPAGE",
    "MADV_NOHUGEPAGE",
    "MADV_DONTDUMP",
    "MADV_POPULATE_READ",
    "MADV_POPULATE_WRITE",
    "MADV_COLLAPSE",
    "MFD_CLOEXEC",
    "MFD_ALLOW_SEALING",
    "MFD_HUGETLB",
    "CLOCK_REALTIME",
    "CLOCK_MONOTONIC",
    "CLOCK_MONOTONIC_RAW",
    "CLOCK_BOOTTIME",
    "GRND_NONBLOCK",
    "GRND_RANDOM",
    "FUTEX_WAIT",
    "FUTEX_WAKE",
    "FUTEX_PRIVATE_FLAG",
    "AF_UNIX",
    "AF_INET",
    "AF_INET6",
    "SOCK_STREAM",
    "SOCK_DGRAM",
    "SOCK_NONBLOCK",
    "SOCK_CLOEXEC",
    "SOL_SOCKET",
    "SO_REUSEADDR",
    "SO_REUSEPORT",
    "SO_KEEPALIVE",
    "SO_RCVBUF",
    "SO_SNDBUF",
    "SO_ERROR",
    "SO_LINGER",
    "IPPROTO_TCP",
    "IPPROTO_UDP",
    "IPPROTO_IPV6",
    "IPV6_V6ONLY",
    "TCP_NODELAY",
    "TCP_QUICKACK",
    "MSG_NOSIGNAL",
    "MSG_DONTWAIT",
    "MSG_WAITALL",
    "POLLIN",
    "POLLOUT",
    "POLLERR",
    "POLLHUP",
    "POLLNVAL",
    "SHUT_RD",
    "SHUT_WR",
    "SHUT_RDWR",
    "EFD_CLOEXEC",
    "EFD_NONBLOCK",
    "EFD_SEMAPHORE",
    "PR_SET_NAME",
    "PR_GET_NAME",
    "O_RDONLY",
    "O_WRONLY",
    "O_RDWR",
    "O_CREAT",
    "O_EXCL",
    "O_TRUNC",
    "O_APPEND",
    "O_NONBLOCK",
    "O_DSYNC",
    "O_DIRECT",
    "O_DIRECTORY",
    "O_CLOEXEC",
    "O_TMPFILE",
    "AT_FDCWD",
    "AT_REMOVEDIR",
]

DESCRIPTORS = ["AT_FDCWD"]

ERRNOS = [
    "EPERM",
    "ENOENT",
    "EINTR",
    "EIO",
    "EBADF",
    "EAGAIN",
    "ENOMEM",
    "EACCES",
    "EFAULT",
    "EBUSY",
    "EEXIST",
    "EINVAL",
    "EISDIR",
    "ENOSPC",
    "EPIPE",
    "ENOSYS",
    "EOPNOTSUPP",
    "EADDRINUSE",
    "ECONNRESET",
    "ENOTCONN",
    "ETIMEDOUT",
    "ECONNREFUSED",
    "EINPROGRESS",
    "ECANCELED",
    "ETIME",
]

LAYOUTS = [
    ("TIMESPEC_SIZE", "sizeof(struct timespec)"),
    ("TIMESPEC_SECONDS", "offsetof(struct timespec, tv_sec)"),
    ("TIMESPEC_NANOSECONDS", "offsetof(struct timespec, tv_nsec)"),
    ("IOVEC_SIZE", "sizeof(struct iovec)"),
    ("IOVEC_BASE", "offsetof(struct iovec, iov_base)"),
    ("IOVEC_LEN", "offsetof(struct iovec, iov_len)"),
    ("SOCKADDR_IN_SIZE", "sizeof(struct sockaddr_in)"),
    ("SOCKADDR_IN_FAMILY", "offsetof(struct sockaddr_in, sin_family)"),
    ("SOCKADDR_IN_PORT", "offsetof(struct sockaddr_in, sin_port)"),
    ("SOCKADDR_IN_ADDRESS", "offsetof(struct sockaddr_in, sin_addr)"),
    ("SOCKADDR_IN6_SIZE", "sizeof(struct sockaddr_in6)"),
    ("SOCKADDR_IN6_FAMILY", "offsetof(struct sockaddr_in6, sin6_family)"),
    ("SOCKADDR_IN6_PORT", "offsetof(struct sockaddr_in6, sin6_port)"),
    ("SOCKADDR_IN6_FLOW", "offsetof(struct sockaddr_in6, sin6_flowinfo)"),
    ("SOCKADDR_IN6_ADDRESS", "offsetof(struct sockaddr_in6, sin6_addr)"),
    ("SOCKADDR_IN6_SCOPE", "offsetof(struct sockaddr_in6, sin6_scope_id)"),
]

EXPECTED = {
    "TIMESPEC_SIZE": 16,
    "TIMESPEC_SECONDS": 0,
    "TIMESPEC_NANOSECONDS": 8,
    "IOVEC_SIZE": 16,
    "IOVEC_BASE": 0,
    "IOVEC_LEN": 8,
}


def program():
    lines = ["#define _GNU_SOURCE"]
    for header in HEADERS:
        lines.append("#include <%s>" % header)
    lines.append("int main(void) {")
    for name in SYSCALLS:
        lines.append('printf("i64 SYS_%s %%lld\\n", (long long)__NR_%s);' % (name.upper(), name))
    for name in FLAGS:
        kind = "i32" if name in DESCRIPTORS else "i64"
        lines.append('printf("%s %s %%lld\\n", (long long)(%s));' % (kind, name, name))
    for name in ERRNOS:
        lines.append('printf("i32 %s %%lld\\n", (long long)(%s));' % (name, name))
    for name, expression in LAYOUTS:
        lines.append('printf("usize %s %%lld\\n", (long long)(%s));' % (name, expression))
    lines.append("return 0; }")
    return "\n".join(lines) + "\n"


def evaluate():
    with tempfile.TemporaryDirectory() as folder:
        source = os.path.join(folder, "probe.c")
        binary = os.path.join(folder, "probe")
        with open(source, "w") as out:
            out.write(program())
        subprocess.run(["cc", "-m64", "-o", binary, source], check=True)
        return subprocess.run([binary], check=True, capture_output=True, text=True).stdout


def main():
    rows = [line.split() for line in evaluate().splitlines()]
    values = {name: int(value) for _, name, value in rows}
    for name, value in EXPECTED.items():
        if values[name] != value:
            raise SystemExit("unexpected layout: %s = %d" % (name, values[name]))
    out = []
    for kind, name, value in rows:
        out.append("pub const %s: %s = %s;" % (name, kind, value))
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "src", "numbers.rs"), "w") as target:
        target.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
