# Unproved crates

Every crate is proved unless listed here with a reason and an exit plan.

| Crate | Scope | Reason | Exit plan |
|---|---|---|---|
| sysraw | whole crate | raw mmap/hugepage `Mapping`, `HugeArena`, io_uring setup/enter, O_DIRECT `openat`, affinity, futex, thread names; `std::os::linux` lacks wrappers | upstream wrappers or per-call contracts as axioms; hand-prove `Mapping` bounds |
| uring | whole crate | raw-pointer + atomic access to kernel-shared ring memory | split SQE encoding into a proved module; hand-prove ring index arithmetic |
| coil | whole crate | raw frame pointers into hugepage buffer pool, io_uring shared buffers | isolate page codec (safe slices) into a proved module; pool stays unproved |
| mdbx, rlpx, elnet | `tests`, `vectors` only | long `&str` vector constants past the prover's 10,000-byte aggregate limit | regenerate vectors as `b"..."` byte strings (CONVENTIONS), drop `unproved_tests` |
