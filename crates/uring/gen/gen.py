import os
import subprocess
import tempfile

HEADERS = ["stddef.h", "stdio.h", "linux/io_uring.h", "linux/time_types.h"]

PARAMS = "struct io_uring_params"
SQE = "struct io_uring_sqe"
CQE = "struct io_uring_cqe"
TIMESPEC = "struct __kernel_timespec"


def size(name, struct):
    return ("usize", name, "sizeof(%s)" % struct)


def offset(name, struct, field):
    return ("usize", name, "offsetof(%s, %s)" % (struct, field))


LAYOUT = [
    size("PARAMS_SIZE", PARAMS),
    offset("PARAMS_SQ_ENTRIES", PARAMS, "sq_entries"),
    offset("PARAMS_CQ_ENTRIES", PARAMS, "cq_entries"),
    offset("PARAMS_FLAGS", PARAMS, "flags"),
    offset("PARAMS_SQ_THREAD_CPU", PARAMS, "sq_thread_cpu"),
    offset("PARAMS_SQ_THREAD_IDLE", PARAMS, "sq_thread_idle"),
    offset("PARAMS_FEATURES", PARAMS, "features"),
    offset("PARAMS_WQ_FD", PARAMS, "wq_fd"),
    offset("PARAMS_SQ_HEAD", PARAMS, "sq_off.head"),
    offset("PARAMS_SQ_TAIL", PARAMS, "sq_off.tail"),
    offset("PARAMS_SQ_RING_MASK", PARAMS, "sq_off.ring_mask"),
    offset("PARAMS_SQ_RING_ENTRIES", PARAMS, "sq_off.ring_entries"),
    offset("PARAMS_SQ_FLAGS", PARAMS, "sq_off.flags"),
    offset("PARAMS_SQ_DROPPED", PARAMS, "sq_off.dropped"),
    offset("PARAMS_SQ_ARRAY", PARAMS, "sq_off.array"),
    offset("PARAMS_CQ_HEAD", PARAMS, "cq_off.head"),
    offset("PARAMS_CQ_TAIL", PARAMS, "cq_off.tail"),
    offset("PARAMS_CQ_RING_MASK", PARAMS, "cq_off.ring_mask"),
    offset("PARAMS_CQ_RING_ENTRIES", PARAMS, "cq_off.ring_entries"),
    offset("PARAMS_CQ_OVERFLOW", PARAMS, "cq_off.overflow"),
    offset("PARAMS_CQ_CQES", PARAMS, "cq_off.cqes"),
    offset("PARAMS_CQ_FLAGS", PARAMS, "cq_off.flags"),
    size("SQE_SIZE", SQE),
    offset("SQE_OPCODE", SQE, "opcode"),
    offset("SQE_FLAGS", SQE, "flags"),
    offset("SQE_IOPRIO", SQE, "ioprio"),
    offset("SQE_FD", SQE, "fd"),
    offset("SQE_OFF", SQE, "off"),
    offset("SQE_ADDR2", SQE, "addr2"),
    offset("SQE_ADDR", SQE, "addr"),
    offset("SQE_LEN", SQE, "len"),
    offset("SQE_OP_FLAGS", SQE, "rw_flags"),
    offset("SQE_FSYNC_FLAGS", SQE, "fsync_flags"),
    offset("SQE_TIMEOUT_FLAGS", SQE, "timeout_flags"),
    offset("SQE_ACCEPT_FLAGS", SQE, "accept_flags"),
    offset("SQE_OPEN_FLAGS", SQE, "open_flags"),
    offset("SQE_MSG_FLAGS", SQE, "msg_flags"),
    offset("SQE_USER_DATA", SQE, "user_data"),
    offset("SQE_BUF_INDEX", SQE, "buf_index"),
    offset("SQE_PERSONALITY", SQE, "personality"),
    offset("SQE_FILE_INDEX", SQE, "file_index"),
    offset("SQE_ADDR3", SQE, "addr3"),
    size("CQE_SIZE", CQE),
    offset("CQE_USER_DATA", CQE, "user_data"),
    offset("CQE_RES", CQE, "res"),
    offset("CQE_FLAGS", CQE, "flags"),
    size("KERNEL_TIMESPEC_SIZE", TIMESPEC),
    offset("KERNEL_TIMESPEC_SECONDS", TIMESPEC, "tv_sec"),
    offset("KERNEL_TIMESPEC_NANOSECONDS", TIMESPEC, "tv_nsec"),
]

EXPECTED = {
    "SQE_SIZE": 64,
    "CQE_SIZE": 16,
    "KERNEL_TIMESPEC_SIZE": 16,
    "KERNEL_TIMESPEC_SECONDS": 0,
    "KERNEL_TIMESPEC_NANOSECONDS": 8,
}

WIDTHS = [
    ("PARAMS_SQ_ENTRIES", PARAMS, "sq_entries", 4),
    ("PARAMS_SQ_ARRAY", PARAMS, "sq_off.array", 4),
    ("PARAMS_CQ_CQES", PARAMS, "cq_off.cqes", 4),
    ("SQE_OPCODE", SQE, "opcode", 1),
    ("SQE_FLAGS", SQE, "flags", 1),
    ("SQE_IOPRIO", SQE, "ioprio", 2),
    ("SQE_FD", SQE, "fd", 4),
    ("SQE_OFF", SQE, "off", 8),
    ("SQE_ADDR", SQE, "addr", 8),
    ("SQE_LEN", SQE, "len", 4),
    ("SQE_OP_FLAGS", SQE, "rw_flags", 4),
    ("SQE_USER_DATA", SQE, "user_data", 8),
    ("SQE_BUF_INDEX", SQE, "buf_index", 2),
    ("SQE_FILE_INDEX", SQE, "file_index", 4),
    ("CQE_USER_DATA", CQE, "user_data", 8),
    ("CQE_RES", CQE, "res", 4),
    ("CQE_FLAGS", CQE, "flags", 4),
]

OPCODES = [
    "NOP",
    "READV",
    "WRITEV",
    "FSYNC",
    "READ_FIXED",
    "WRITE_FIXED",
    "TIMEOUT",
    "TIMEOUT_REMOVE",
    "ACCEPT",
    "ASYNC_CANCEL",
    "CONNECT",
    "OPENAT",
    "CLOSE",
    "READ",
    "WRITE",
    "SEND",
    "RECV",
    "SHUTDOWN",
]

CONSTANTS = [
    ("u8", "IOSQE_FIXED_FILE"),
    ("u8", "IOSQE_IO_DRAIN"),
    ("u8", "IOSQE_IO_LINK"),
    ("u8", "IOSQE_IO_HARDLINK"),
    ("u8", "IOSQE_ASYNC"),
    ("u8", "IOSQE_CQE_SKIP_SUCCESS"),
    ("u32", "IORING_SETUP_IOPOLL"),
    ("u32", "IORING_SETUP_SQPOLL"),
    ("u32", "IORING_SETUP_SQ_AFF"),
    ("u32", "IORING_SETUP_CQSIZE"),
    ("u32", "IORING_SETUP_CLAMP"),
    ("u32", "IORING_SETUP_ATTACH_WQ"),
    ("u32", "IORING_SETUP_SUBMIT_ALL"),
    ("u32", "IORING_SETUP_COOP_TASKRUN"),
    ("u32", "IORING_SETUP_SINGLE_ISSUER"),
    ("u32", "IORING_SETUP_DEFER_TASKRUN"),
    ("u32", "IORING_SETUP_NO_SQARRAY"),
    ("u32", "IORING_FEAT_SINGLE_MMAP"),
    ("u32", "IORING_FEAT_NODROP"),
    ("u32", "IORING_FEAT_SUBMIT_STABLE"),
    ("u32", "IORING_FEAT_EXT_ARG"),
    ("u32", "IORING_ENTER_GETEVENTS"),
    ("u32", "IORING_ENTER_SQ_WAKEUP"),
    ("u32", "IORING_ENTER_SQ_WAIT"),
    ("u32", "IORING_SQ_NEED_WAKEUP"),
    ("u32", "IORING_SQ_CQ_OVERFLOW"),
    ("u64", "IORING_OFF_SQ_RING"),
    ("u64", "IORING_OFF_CQ_RING"),
    ("u64", "IORING_OFF_SQES"),
    ("u32", "IORING_REGISTER_BUFFERS"),
    ("u32", "IORING_UNREGISTER_BUFFERS"),
    ("u32", "IORING_REGISTER_FILES"),
    ("u32", "IORING_UNREGISTER_FILES"),
    ("u32", "IORING_REGISTER_EVENTFD"),
    ("u32", "IORING_UNREGISTER_EVENTFD"),
    ("u32", "IORING_REGISTER_IOWQ_MAX_WORKERS"),
    ("u32", "IORING_FSYNC_DATASYNC"),
    ("u32", "IORING_TIMEOUT_ABS"),
    ("u32", "IORING_TIMEOUT_ETIME_SUCCESS"),
    ("u32", "IORING_CQE_F_BUFFER"),
    ("u32", "IORING_CQE_F_MORE"),
]


def program():
    lines = ["#include <%s>" % header for header in HEADERS]
    lines.append("int main(void) {")
    for kind, name, expression in LAYOUT:
        lines.append('printf("%s %s %%llu\\n", (unsigned long long)(%s));' % (kind, name, expression))
    for name, struct, field, _ in WIDTHS:
        lines.append('printf("width %s %%llu\\n", (unsigned long long)sizeof(((%s *)0)->%s));' % (name, struct, field))
    for name in OPCODES:
        lines.append('printf("u8 IORING_OP_%s %%llu\\n", (unsigned long long)(IORING_OP_%s));' % (name, name))
    for kind, name in CONSTANTS:
        lines.append('printf("%s %s %%llu\\n", (unsigned long long)(%s));' % (kind, name, name))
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
    values = {name: int(value) for kind, name, value in rows if kind != "width"}
    widths = {name: int(value) for kind, name, value in rows if kind == "width"}
    for name, value in EXPECTED.items():
        if values[name] != value:
            raise SystemExit("unexpected layout: %s = %d" % (name, values[name]))
    for name, _, _, width in WIDTHS:
        if widths[name] != width:
            raise SystemExit("unexpected width: %s = %d" % (name, widths[name]))
    out = ["pub const %s: %s = %s;" % (name, kind, value) for kind, name, value in rows if kind != "width"]
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "src", "layout.rs"), "w") as target:
        target.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
