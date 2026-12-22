# Unproved crates

Every crate is proved unless listed here with a reason and an exit plan.

| Crate | Scope | Reason | Exit plan |
|---|---|---|---|
| sysraw | whole crate | raw mmap/hugepage `Mapping`, `HugeArena`, io_uring setup/enter, O_DIRECT `openat`, affinity, futex, thread names; `std::os::linux` lacks wrappers | upstream wrappers or per-call contracts as axioms; hand-prove `Mapping` bounds |
| uring | whole crate | raw-pointer + atomic access to kernel-shared ring memory | split SQE encoding into a proved module; hand-prove ring index arithmetic |
| coil | whole crate | raw frame pointers into hugepage buffer pool, io_uring shared buffers | isolate page codec (safe slices) into a proved module; pool stays unproved |
| import | whole crate | hugepage scratch slices (sysraw), O_DIRECT bulk page writes, concurrent page allocator | move page encoding to coil's proved codec module once split; allocator behind a proved interface |
| rootd | whole crate | depends on unproved coil/sysraw (PageBacking, frontier arena) | prove pure `subtrie` module standalone; drop once coil's codec is split out |
| forge | whole crate | jumps into machine code the JIT wrote, reads and writes frames through raw pointers from it, maps executable memory | translation validation of each trace against the interpreter's semantics; `jit`, which writes the code, is proved memory-safe already |
| follow | whole crate | glue over unproved coil/rootd (CoilBacking, diff -> ChangeSet, root check + commit); a proved crate may not depend on an unproved one | proved once coil exposes a proved read/commit interface |

`sched` has no unproved scope: scheduler, MV memory and the thread glue (`std::thread::scope`, `Mutex`, `Condvar`, atomics) are Rust-dialect code proved safe. Pinning and futex waits would go through `sysraw` and add a row here.
