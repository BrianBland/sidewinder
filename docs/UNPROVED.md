# Unproved crates

Every crate is proved unless listed here with a reason and an exit plan.

| Crate | Reason | Exit plan |
|---|---|---|
| sys | generic libc `syscall` imports are `unsafe` (proved code cannot call them); raw-pointer slices over mmap memory | per-syscall `safe` imports with contracts as axioms; hand-prove `Mapping` |
| uring | raw-pointer + atomic access to kernel-shared ring memory | split SQE encoding into a proved module; hand-prove ring index arithmetic once sys has contracts |
| coil | raw frame pointers into hugepage buffer pool, io_uring shared buffers | isolate page codec (safe slices) into a proved module; pool stays unproved |
| rpcserver | raw `poll`/`sendto` syscalls via sys::raw (sys lacks wrappers) | add `poll` and `send` to sys, then prove |
